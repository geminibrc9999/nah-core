#!/usr/bin/env python3
"""
nah_back_station.py (v8.0 — Zero-Admin HTTP/1.1 Server & Hands-Off Operator CLI)
Executable server and hands-off operator/auditor entrypoint for the nah
Micro-Bank Station: auto-bootstraps 0600 keys, WAL storage, and appreciation-
tunable nah_station.env on first boot (with an offline backup reminder); serves
the bounded thread-pooled HTTP/1.1 JSON API (with Expect: 100-continue,
sub-millisecond keep-alive shutdown, TCP-RST-safe POST rejections, HEAD health
probes, IPv6 /64 rate limiting, and zero admin HTTP endpoints); and provides
the path-anchored everyday-English CLI (--setup, --status, --backup, --restore,
--withdraw-all, and --verify-backing).
Requires Files 1, 2, 7..9, and 12..15.
"""

import argparse
import concurrent.futures
import contextlib
import getpass
import http.server
import json
import os
import signal
import socket
import sys
import threading
import time
import urllib.parse

from nah_back_keys import (
    BEACON_ADDRESS, DEFAULT_COLD_ADDRESS, DEFAULT_ENV_FILE,
    MIN_PASSPHRASE_CHARS, STATION_VERSION, load_existing_autonomous_keys,
    validate_distinct_user_p2tr, zero_wipe_bytes,
)
from nah_back_rules import (
    BoundedLRUBuckets, check_rate_limit, is_loopback_peer,
    normalize_peer_station_url, normalize_rate_limit_ip, parse_strict_json,
    sanitize_log_str,
)
from nah_back_storage import StationDB
from nah_back_sync import validate_upstream_base_url
from nah_back_network import BitcoinNahNode
from nah_back_guard import StationSafetyGuard
from nah_back_worker import StationWorker, start_background_workers
from nah_back_bank import StationBank
from nah_back_setup import (
    API_PREFIX, StationConfig, collect_station_status,
    ensure_station_bootstrapped, export_sealed_station_backup,
    format_http_host_port, import_unsealed_station_backup,
    is_station_db_locked, setup_station_data, verify_account_por_cli,
)

# ==============================================================================
# IMMUTABLE HTTP SERVER & RATE-LIMIT CONSTANTS
# ==============================================================================
HTTP_WORKER_THREADS = 64
HTTP_LISTEN_BACKLOG = 128
SOCKET_TIMEOUT_SEC = 15.0
KEEPALIVE_IDLE_TIMEOUT_SEC = 2.0
REJECT_DRAIN_TIMEOUT_SEC = 0.25
MAX_QUERY_STRING_CHARS = 2_048
MAX_QUERY_PARAMS = 32
MAX_STD_POST_BODY_BYTES = 65_536
MAX_TX_POST_BODY_BYTES = 1_048_576
HTTP_READ_LIMIT_PER_MIN = 240
HTTP_WRITE_LIMIT_PER_MIN = 120

_LARGE_TX_SUBPATHS = frozenset((
    "/pocket/deposit",
    "/channel/confirm_open",
    "/channel/dual_open",
    "/channel/prepare_dual_open",
))
_POST_ROUTE_METHODS = {
    "/quote": "get_quote",
    "/peers/announce": "receive_peer_announcement",
    "/bridges/register": "register_bridge_quote",
    "/bridges/quote": "register_bridge_quote",
    "/bridges/accept": "accept_bridge_htlc",
    "/pocket/pay": "execute_pocket_pay",
    "/pocket/deposit": "register_pocket_deposit",
    "/pocket/htlc/lock": "lock_pocket_htlc",
    "/pocket/htlc_lock": "lock_pocket_htlc",
    "/pocket/htlc/claim": "claim_pocket_htlc",
    "/pocket/htlc_claim": "claim_pocket_htlc",
    "/pocket/htlc/cancel": "cancel_pocket_htlc",
    "/pocket/htlc_cancel": "cancel_pocket_htlc",
    "/pocket/withdraw/prepare": "prepare_pocket_withdraw",
    "/pocket/prepare_withdraw": "prepare_pocket_withdraw",
    "/pocket/withdraw/finalize": "finalize_pocket_withdraw",
    "/pocket/finalize_withdraw": "finalize_pocket_withdraw",
    "/pocket/withdraw/confirm": "finalize_pocket_withdraw",
    "/pocket/withdraw/cancel": "cancel_pocket_withdraw",
    "/pocket/cancel_withdraw": "cancel_pocket_withdraw",
    "/pocket/withdraw/sponsored": "execute_sponsored_withdraw",
    "/pocket/sponsored_withdraw": "execute_sponsored_withdraw",
    "/channel/presign_open": "presign_channel_open",
    "/channel/dual_open": "prepare_inbound_channel_open",
    "/channel/prepare_dual_open": "prepare_inbound_channel_open",
    "/channel/cancel_dual_open": "cancel_inbound_channel_open",
    "/channel/dual_cancel": "cancel_inbound_channel_open",
    "/channel/confirm_open": "confirm_channel_open",
    "/channel/session": "request_channel_session",
    "/channel/pay": "execute_channel_to_pocket",
    "/channel/to_pocket": "execute_channel_to_pocket",
    "/channel/refill": "refill_channel_from_pocket",
    "/channel/from_pocket": "refill_channel_from_pocket",
    "/channel/htlc/add": "channel_add_htlc",
    "/channel/add_htlc": "channel_add_htlc",
    "/channel/htlc/resolve": "channel_settle_or_timeout_htlc",
    "/channel/resolve_htlc": "channel_settle_or_timeout_htlc",
    "/channel/close": "cooperative_close_channel",
    "/channel/coop_close": "cooperative_close_channel",
    "/channel/refund": "refund_unactivated_deposit",
    "/channel/refund_deposit": "refund_unactivated_deposit",
    "/channel/backups": "export_signed_channel_backups",
    "/channel/export_backups": "export_signed_channel_backups",
}


# === 1. WALLET ERROR CLASSIFIER, PROXY IP EXTRACTOR & HTTP DISPATCHER ===
def classify_api_error(err_msg):
    """Maps everyday-English ValueError messages to stable wallet error codes & HTTP statuses."""
    msg = str(err_msg or "Invalid request").strip() or "Invalid request"
    low = msg.lower()

    if "rate limit" in low or "too many requests" in low:
        return 429, "rate_limited", msg
    if "cooldown active" in low or "pickup window is still active" in low:
        return 429, "cooldown_active", msg
    if (
        "catching up with bitcoin" in low
        or "startup sync is still finishing" in low
        or "safety check is refreshing" in low
    ):
        return 503, "station_syncing", msg
    if (
        "temporarily unavailable" in low
        or "spend check unavailable" in low
        or "broadcast service unavailable" in low
        or "could not verify peer station vault balance" in low
    ):
        return 503, "upstream_unavailable", msg
    if (
        "paused after a station backup restore" in low
        or "24-hour post-restore safety check" in low
    ):
        return 409, "stale_backup_hold", msg
    if "payment counter is out of sync" in low or "update number mismatch" in low:
        return 409, "nonce_mismatch", msg
    if (
        "changed at the same time" in low
        or "changed concurrently" in low
        or "already in progress" in low
        or "already closing" in low
        or "already in use or locked" in low
        or "already locked by an active" in low
        or "only one active locked payment" in low
        or "pending locked payment" in low
    ):
        return 409, "state_conflict", msg
    if (
        "station vault does not have enough" in low
        or "vault packets busy" in low
        or "vault packets are busy" in low
        or "not enough surplus vault btc" in low
        or "exceeds current available pool" in low
        or "pocket slots are full" in low
    ):
        return 409, "insufficient_liquidity", msg
    if "invalid wallet signature" in low or "clock is out of sync" in low:
        return 401, "auth_failed", msg
    if (
        "2-of-2 account not found" in low
        or "route not found" in low
        or "route record was not found" in low
        or "unknown or expired transfer receipt" in low
        or "deposit record not found" in low
        or "withdrawal record not found" in low
        or "no matching incoming pocket locked payment" in low
        or "no matching outgoing pocket locked payment" in low
        or "no matching cross-station locked payment" in low
    ):
        return 404, "not_found", msg
    if (
        "not enough nah" in low
        or "do not cover" in low
        or "does not cover" in low
    ):
        return 400, "insufficient_funds", msg
    if "expired" in low:
        return 400, "expired", msg
    return 400, "invalid_request", msg


def _extract_client_ip(raw_peer_ip, headers, cfg):
    peer = str(raw_peer_ip or "").strip()
    if headers is not None and is_loopback_peer(peer) and bool(getattr(cfg, "trust_local_proxy", False)):
        if bool(getattr(cfg, "trust_cf_connecting_ip", False)):
            cf_ip = str(headers.get("CF-Connecting-IP") or "").strip()
            if cf_ip:
                return normalize_rate_limit_ip(cf_ip)
        xff = str(headers.get("X-Forwarded-For") or "").strip()
        if xff:
            # Rightmost hop appended by the trusted local proxy prevents client XFF spoofing
            hop = xff.split(",")[-1].strip()
            if hop:
                return normalize_rate_limit_ip(hop)
        xri = str(headers.get("X-Real-IP") or "").strip()
        if xri:
            return normalize_rate_limit_ip(xri)
    return normalize_rate_limit_ip(peer)


def _parse_query_dict(raw_qs):
    qs = str(raw_qs or "")
    if not qs:
        return {}
    if len(qs) > MAX_QUERY_STRING_CHARS:
        raise ValueError("URL query parameters exceed maximum allowed length")
    pairs = urllib.parse.parse_qsl(qs, keep_blank_values=False, encoding="utf-8", errors="strict")
    if len(pairs) > MAX_QUERY_PARAMS:
        raise ValueError("Too many URL query parameters")
    out = {}
    for k, v in pairs:
        kl = k.strip()
        if kl in out:
            raise ValueError(f"Duplicate URL query parameter '{sanitize_log_str(kl, 24)}'")
        out[kl] = v.strip()
    return out


def dispatch_station_http_request(
    bank, method, path_with_query, raw_body=b"", headers=None, peer_ip="127.0.0.1"
):
    """Dispatches one HTTP GET, HEAD, or POST request against StationBank -> (status_code, payload_dict)."""
    _ = (headers, peer_ip)
    m = str(method or "GET").upper()
    parts = urllib.parse.urlsplit(str(path_with_query or "/"))
    clean_path = parts.path.rstrip("/") or "/"

    try:
        if m in ("GET", "HEAD"):
            q = _parse_query_dict(parts.query)
            if clean_path in ("/healthz", f"{API_PREFIX}/healthz"):
                res = bank.get_healthz()
                return (200 if res.get("ok") else 503), res

            if not clean_path.startswith(API_PREFIX + "/"):
                return 404, {"ok": False, "code": "not_found", "error": "Unknown Station API endpoint"}

            sub = clean_path[len(API_PREFIX) :]
            if sub == "/info":
                return 200, bank.get_info()
            if sub == "/quote":
                return 200, bank.get_quote(q)
            if sub == "/peers":
                return 200, bank.get_peers(q)
            if sub == "/bridges":
                return 200, bank.get_bridges(q)
            if sub.startswith("/state/"):
                seg = sub[len("/state/") :]
                if "/" not in seg and seg:
                    return 200, bank.get_address_state(urllib.parse.unquote(seg))
            if sub.startswith("/coins/") or sub.startswith("/utxos/"):
                seg = sub.split("/", 2)[2]
                if "/" not in seg and seg:
                    return 200, bank.get_address_utxos(urllib.parse.unquote(seg), q)
            if sub.startswith("/receipt/"):
                seg = sub[len("/receipt/") :]
                if "/" not in seg and seg:
                    return 200, bank.get_receipt(urllib.parse.unquote(seg))
            if sub.startswith("/htlc/preimage/"):
                seg = sub[len("/htlc/preimage/") :]
                if "/" not in seg and seg:
                    return 200, bank.get_htlc_preimage(urllib.parse.unquote(seg))
            if sub.startswith("/htlc/"):
                seg = sub[len("/htlc/") :]
                if "/" not in seg and seg:
                    return 200, bank.get_htlc_preimage(urllib.parse.unquote(seg))
            if sub.startswith("/channel/revpub/"):
                seg = sub[len("/channel/revpub/") :]
                if "/" not in seg and seg:
                    return 200, bank.get_channel_next_revpub(urllib.parse.unquote(seg))
            if sub.startswith("/channel/") and sub.endswith("/next_revpub"):
                seg = sub[len("/channel/") : -len("/next_revpub")]
                if "/" not in seg and seg:
                    return 200, bank.get_channel_next_revpub(urllib.parse.unquote(seg))

            if m == "HEAD" and sub in _POST_ROUTE_METHODS:
                return 405, {"ok": False, "code": "method_not_allowed", "error": "Unsupported HTTP method"}
            return 404, {"ok": False, "code": "not_found", "error": "Unknown Station API endpoint"}

        if m == "POST":
            if not clean_path.startswith(API_PREFIX + "/"):
                return 404, {"ok": False, "code": "not_found", "error": "Unknown Station API endpoint"}
            sub = clean_path[len(API_PREFIX) :]
            method_name = _POST_ROUTE_METHODS.get(sub)
            if method_name is None:
                return 404, {"ok": False, "code": "not_found", "error": "Unknown Station API endpoint"}

            body = parse_strict_json(raw_body) if raw_body else {}
            fn = getattr(bank, method_name)
            return 200, fn(body)

        return 405, {"ok": False, "code": "method_not_allowed", "error": "Unsupported HTTP method"}
    except ValueError as exc:
        st_code, err_code, plain_msg = classify_api_error(str(exc))
        return st_code, {"ok": False, "code": err_code, "error": plain_msg}
    except Exception:
        return 500, {
            "ok": False,
            "code": "internal_error",
            "error": "Station encountered an unexpected internal error — please try again",
        }


# === 2. BOUNDED HTTP/1.1 SERVER WITH 100-CONTINUE & FAST KEEP-ALIVE SHUTDOWN ===
class StationHTTPRequestHandler(http.server.BaseHTTPRequestHandler):
    """HTTP/1.1 JSON handler with TCP_NODELAY, Expect: 100-continue, HEAD & TCP-RST-free rejections."""

    protocol_version = "HTTP/1.1"
    server_version = f"nah-station/{STATION_VERSION}"
    sys_version = ""

    def setup(self):
        self._requests_handled = 0
        super().setup()
        self.connection.settimeout(SOCKET_TIMEOUT_SEC)
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

    def handle_one_request(self):
        if getattr(self.server, "_closing", False):
            self.close_connection = True
            return
        if self._requests_handled > 0:
            if not self.server.mark_conn_idle(self.connection):
                self.close_connection = True
                return
            try:
                self.connection.settimeout(KEEPALIVE_IDLE_TIMEOUT_SEC)
            except OSError:
                self.server.mark_conn_active(self.connection)
                self.close_connection = True
                return
        try:
            super().handle_one_request()
        except OSError:
            self.close_connection = True
        finally:
            self.server.mark_conn_active(self.connection)
            self._requests_handled += 1

    def parse_request(self):
        self.server.mark_conn_active(self.connection)
        try:
            self.connection.settimeout(SOCKET_TIMEOUT_SEC)
        except OSError:
            pass
        ok = super().parse_request()
        if ok and getattr(self.server, "_closing", False):
            self.close_connection = True
        return ok

    def log_message(self, format, *args):
        _ = (format, args)
        return

    def _drain_unread_body(self, cl_int):
        """Drains small unread POST bodies before closing rejected sockets so TCP sends FIN instead of RST."""
        if cl_int <= 0 or cl_int > MAX_STD_POST_BODY_BYTES:
            return
        if self.headers.get("Expect") is not None:
            return
        try:
            self.connection.settimeout(REJECT_DRAIN_TIMEOUT_SEC)
            rem = int(cl_int)
            while rem > 0:
                chunk = self.rfile.read(min(8192, rem))
                if not chunk:
                    break
                rem -= len(chunk)
        except OSError:
            pass

    def _send_json_bytes(self, status_code, payload_dict, close_conn=False, head_only=False):
        raw = json.dumps(payload_dict, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if (
            close_conn
            or getattr(self.server, "_closing", False)
            or status_code in (400, 408, 411, 413, 415, 417, 429, 500)
        ):
            self.close_connection = True
        cors = getattr(self.server.cfg, "cors_allow_origin", "*") or "*"

        self.send_response(int(status_code))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        self.send_header("Access-Control-Allow-Origin", cors)
        self.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept")
        if int(status_code) in (429, 503):
            self.send_header("Retry-After", "5")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if not head_only:
            self.wfile.write(raw)

    def do_OPTIONS(self):
        cors = getattr(self.server.cfg, "cors_allow_origin", "*") or "*"
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.send_header("Access-Control-Allow-Origin", cors)
        self.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept")
        self.send_header("Access-Control-Max-Age", "600")
        if getattr(self.server, "_closing", False):
            self.close_connection = True
            self.send_header("Connection", "close")
        self.end_headers()

    def _handle_get_or_head(self, head_only=False):
        if len(self.headers) > 64:
            self._send_json_bytes(
                400, {"ok": False, "code": "too_many_headers", "error": "Too many HTTP headers"},
                close_conn=True, head_only=head_only,
            )
            return
        raw_peer = self.client_address[0]
        client_ip = _extract_client_ip(raw_peer, self.headers, self.server.cfg)
        try:
            check_rate_limit(self.server.ip_read_buckets, client_ip, HTTP_READ_LIMIT_PER_MIN)
        except ValueError:
            self._send_json_bytes(
                429,
                {
                    "ok": False,
                    "code": "rate_limited",
                    "error": "Too many requests from this network address — wait a moment and try again",
                },
                close_conn=True,
                head_only=head_only,
            )
            return
        method_s = "HEAD" if head_only else "GET"
        st_code, payload = dispatch_station_http_request(
            self.server.bank, method_s, self.path, b"", self.headers, peer_ip=raw_peer
        )
        self._send_json_bytes(st_code, payload, head_only=head_only)

    def do_GET(self):
        self._handle_get_or_head(head_only=False)

    def do_HEAD(self):
        self._handle_get_or_head(head_only=True)

    def do_POST(self):
        if len(self.headers) > 64:
            self._send_json_bytes(
                400, {"ok": False, "code": "too_many_headers", "error": "Too many HTTP headers"}, close_conn=True
            )
            return

        if self.headers.get("Transfer-Encoding") is not None:
            self._send_json_bytes(
                411,
                {
                    "ok": False,
                    "code": "length_required",
                    "error": "Streaming uploads are not supported — send a standard JSON request with Content-Length",
                },
                close_conn=True,
            )
            return

        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None or not str(raw_cl).strip().isdigit():
            self._send_json_bytes(
                411,
                {"ok": False, "code": "length_required", "error": "Valid Content-Length header is required"},
                close_conn=True,
            )
            return
        cl_int = int(str(raw_cl).strip(), 10)

        parts = urllib.parse.urlsplit(self.path)
        clean_path = parts.path.rstrip("/") or "/"
        if not clean_path.startswith(API_PREFIX + "/"):
            self._drain_unread_body(cl_int)
            self._send_json_bytes(
                404, {"ok": False, "code": "not_found", "error": "Unknown Station API endpoint"}, close_conn=True
            )
            return

        sub = clean_path[len(API_PREFIX) :]
        if sub not in _POST_ROUTE_METHODS:
            self._drain_unread_body(cl_int)
            self._send_json_bytes(
                404, {"ok": False, "code": "not_found", "error": "Unknown Station API endpoint"}, close_conn=True
            )
            return

        raw_peer = self.client_address[0]
        client_ip = _extract_client_ip(raw_peer, self.headers, self.server.cfg)
        try:
            check_rate_limit(self.server.ip_write_buckets, client_ip, HTTP_WRITE_LIMIT_PER_MIN)
        except ValueError:
            self._drain_unread_body(cl_int)
            self._send_json_bytes(
                429,
                {
                    "ok": False,
                    "code": "rate_limited",
                    "error": "Too many requests from this network address — wait a moment and try again",
                },
                close_conn=True,
            )
            return

        max_body = MAX_TX_POST_BODY_BYTES if sub in _LARGE_TX_SUBPATHS else MAX_STD_POST_BODY_BYTES
        if cl_int > max_body:
            self._send_json_bytes(
                413,
                {"ok": False, "code": "payload_too_large", "error": f"Request body exceeds {max_body:,}-byte limit"},
                close_conn=True,
            )
            return

        if cl_int > 0:
            ct = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if ct and ct != "application/json":
                self._drain_unread_body(cl_int)
                self._send_json_bytes(
                    415,
                    {"ok": False, "code": "unsupported_media_type", "error": "Content-Type must be application/json"},
                    close_conn=True,
                )
                return

        # Handle HTTP/1.1 Expect: 100-continue before reading rfile (prevents 1s libcurl/mobile stalls)
        exp_hdr = self.headers.get("Expect")
        if exp_hdr is not None:
            if str(exp_hdr).strip().lower() != "100-continue":
                self._send_json_bytes(
                    417,
                    {"ok": False, "code": "expectation_failed", "error": "Unsupported HTTP Expect header"},
                    close_conn=True,
                )
                return
            if self.request_version != "HTTP/0.9":
                self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                self.wfile.flush()

        body_buf = bytearray()
        while len(body_buf) < cl_int:
            chunk = self.rfile.read(cl_int - len(body_buf))
            if not chunk:
                break
            body_buf.extend(chunk)
        if len(body_buf) != cl_int:
            self._send_json_bytes(
                400, {"ok": False, "code": "truncated_body", "error": "Request body was truncated"}, close_conn=True
            )
            return

        st_code, payload = dispatch_station_http_request(
            self.server.bank, "POST", self.path, bytes(body_buf), self.headers, peer_ip=raw_peer
        )
        self._send_json_bytes(st_code, payload)


class BoundedStationHTTPServer(http.server.HTTPServer):
    """Bounded thread-pooled HTTP/1.1 server supporting IPv4/IPv6 binds & instant idle keep-alive wakeup."""

    allow_reuse_address = True
    request_queue_size = HTTP_LISTEN_BACKLOG

    def __init__(self, bank, host=None, port=None, max_workers=HTTP_WORKER_THREADS):
        self.bank = bank
        self.cfg = bank.cfg
        raw_h = str(host if host is not None else self.cfg.host).strip()
        if raw_h.startswith("[") and raw_h.endswith("]"):
            raw_h = raw_h[1:-1]
        bind_port = int(self.cfg.port if port is None else port)

        if ":" in raw_h:
            self.address_family = socket.AF_INET6
        else:
            self.address_family = socket.AF_INET

        self.ip_read_buckets = BoundedLRUBuckets()
        self.ip_write_buckets = BoundedLRUBuckets()
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=max(4, int(max_workers)), thread_name_prefix="nah-http"
        )
        self._idle_lock = threading.Lock()
        self._idle_conns = set()
        self._closing = False
        super().__init__((raw_h, bind_port), StationHTTPRequestHandler)

    def mark_conn_idle(self, conn):
        with self._idle_lock:
            if self._closing:
                return False
            self._idle_conns.add(conn)
            return True

    def mark_conn_active(self, conn):
        with self._idle_lock:
            self._idle_conns.discard(conn)
            return not self._closing

    def wake_idle_connections(self):
        with self._idle_lock:
            self._closing = True
            conns = list(self._idle_conns)
            self._idle_conns.clear()
        for c in conns:
            try:
                c.shutdown(socket.SHUT_RD)
            except OSError:
                pass

    def handle_error(self, request, client_address):
        _, exc, _ = sys.exc_info()
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout)):
            return
        if self._closing and isinstance(exc, OSError):
            return
        super().handle_error(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.mark_conn_active(request)
            self.shutdown_request(request)

    def process_request(self, request, client_address):
        if self._closing:
            self.shutdown_request(request)
            return
        try:
            self._pool.submit(self.process_request_thread, request, client_address)
        except RuntimeError:
            self.shutdown_request(request)

    def shutdown(self):
        self.wake_idle_connections()
        super().shutdown()

    def server_close(self):
        self.wake_idle_connections()
        try:
            super().server_close()
        finally:
            self._pool.shutdown(wait=True, cancel_futures=False)


# === 3. SHARED STATION STACK CONTEXT, AUTO-BOOTSTRAP SERVER & FORMATTERS ===
@contextlib.contextmanager
def open_station_stack(cfg, sync_startup=True, fail_on_sync_error=False, **node_mocks):
    """Opens StationBank + SafetyGuard + Worker with zero key leaks in RAM."""
    if not os.path.exists(cfg.key_path):
        raise ValueError(
            f"Station key file not found ({cfg.key_path}) — start `python3 nah_back_station.py` or run `--setup` first"
        )
    ch_priv, v_priv, rev_seed = load_existing_autonomous_keys(cfg.key_path)
    bank = None
    try:
        db = StationDB(cfg.db_path, cfg=cfg)
        try:
            node = BitcoinNahNode(cfg, **node_mocks)
        except BaseException:
            db.close()
            raise
        bank = StationBank(cfg, db, node, ch_priv, v_priv, rev_seed)
    finally:
        zero_wipe_bytes(ch_priv)
        zero_wipe_bytes(v_priv)
        zero_wipe_bytes(rev_seed)

    try:
        guard = StationSafetyGuard(bank)
        worker = StationWorker(bank, safety_guard=guard)
        if sync_startup:
            synced = False
            try:
                synced = bool(worker.sync_vault_startup_spends())
                if synced:
                    guard.run_safety_guard_pass()
            except Exception:
                if fail_on_sync_error:
                    raise
            if not synced and fail_on_sync_error:
                raise ValueError(
                    "Station could not finish syncing with Bitcoin — check EXPLORER_API (or local node settings) in nah_station.env and retry"
                )
        yield bank, guard, worker
    finally:
        if bank is not None:
            bank.close()


def _fmt_ts_utc(unix_ts):
    ts = int(unix_ts or 0)
    if ts <= 0:
        return "N/A"
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))


def _print_setup_summary(res):
    print(f"=== nah Micro-Bank Station v{res['station_version']} Setup Complete ===")
    print(f"Configuration File : {res['env_path']} (edit constants here as nah appreciates)")
    print(f"Database File      : {res['db_path']}")
    print(f"Master Key File    : {res['key_path']} (permissions locked to 0600)")
    print(f"Explorer API       : {res['explorer_api'] or '(local node mode)'}")
    print(f"Public HTTPS URL   : {res['public_url'] or '(local / private mode)'}")
    print("")
    print("Your Station Bitcoin Addresses:")
    print(f"  Vault Address (fund nah + BTC fee sats here) : {res['vault_address']}")
    print(f"  2-of-2 Account Signing Key Address           : {res['channel_station_address']}")
    cold_lbl = (
        res["cold_address"]
        if res["cold_address_configured"]
        else "(not set yet — re-run --setup to enable automatic Cold profit sweeps)"
    )
    print(f"  Cold Savings Wallet (100% surplus profits)   : {cold_lbl}")
    print("")
    print("Hands-Off Lifecycle:")
    print("  1. Save an encrypted Station backup : python3 nah_back_station.py --backup station.nahbkp")
    print("  2. Check readiness & harvest status : python3 nah_back_station.py --status")
    print("  3. Launch 24/7 hands-off Station    : python3 nah_back_station.py")


def _print_status_summary(res):
    verdict = "READY & HEALTHY" if (res["ok"] and res.get("status") == "HEALTHY") else (
        res.get("status", "READY") if res["ok"] else "ACTION NEEDED"
    )
    srv = "Running (24/7 hands-off)" if res.get("server_running") else "Stopped"
    net = res.get("network") or {}
    fees = res.get("feerates_sat_vb") or {}
    cold_lbl = (
        res["cold_address"]
        if res.get("cold_address") and res["cold_address"] != DEFAULT_COLD_ADDRESS
        else "(not set yet — run --setup to enable automatic profit sweeps)"
    )

    print(f"=== nah Micro-Bank Station v{res['station_version']} Status & Harvest: {verdict} ===")
    print(f"Server Process     : {srv}")
    print(f"Summary            : {res.get('status_note')}")
    print(f"Vault Address      : {res.get('vault_address') or '(not initialized)'}")
    print(f"Cold Wallet        : {cold_lbl}")
    print(f"Public HTTPS URL   : {res.get('public_url') or '(local / private mode)'}")

    if net.get("probed") and net.get("synced"):
        print(
            f"Timechain Sync     : Bitcoin block {int(net.get('btc_tip_height', 0)):,} | "
            f"nah block {int(net.get('nah_tip_height', 0)):,}"
        )
    if fees:
        print(
            f"Bitcoin Feerates   : Fast {fees.get('fastest_sat_vb')} sat/vB | "
            f"30-min {fees.get('half_hour_sat_vb')} sat/vB | "
            f"Floor {fees.get('minimum_sat_vb')} sat/vB"
        )

    if res.get("db_exists") and "vault_nahs" in res:
        acc_sats = int(res.get("accreted_carrier_sats", 0))
        piggy_lbl = f" + {acc_sats:,} piggybacked harvest sats" if acc_sats > 0 else ""
        print("")
        print("1-for-1 Vault Backing & Self-Custody Accounts:")
        print(
            f"  Vault Backing    : {int(res['vault_nahs']):,} Vault nah covering "
            f"{int(res['pocket_liabilities_nahs']):,} user Pocket nah "
            f"({int(res['free_unallocated_nahs']):,} free nah)"
        )
        print(
            f"  BTC Reserves     : {int(res['usable_sats']):,} plain fee sats{piggy_lbl} "
            f"({int(res['confirmed_bond_sats']):,} total confirmed bond sats)"
        )
        print(
            f"  Active Accounts  : {int(res['active_pockets']):,} Pockets | "
            f"{int(res['active_channels']):,} 2-of-2 Accounts "
            f"({int(res['channel_station_nahs']):,} nah leased receiving room)"
        )
        print(
            f"  Peer Mesh        : {int(res['verified_peer_stations']):,} verified Stations | "
            f"{int(res['active_bridge_quotes']):,} cross-Station connectors"
        )
        print("")
        print("Hands-Off Harvest Summary:")
        print(
            f"  Last 30 Days     : {int(res['transfers_30d_count']):,} transfers | "
            f"+{int(res['earned_operator_fees_30d_nah']):,} nah & "
            f"+{int(res['earned_ceremony_sats_30d']):,} BTC sats harvested"
        )
        print(
            f"  Lifetime Harvest : {int(res['lifetime_transfers_count']):,} transfers | "
            f"+{int(res['lifetime_earned_fee_nah']):,} nah & "
            f"+{int(res['lifetime_earned_fee_sats']):,} BTC sats harvested"
        )
        print(
            f"  Swept to Cold    : {int(res['total_cold_swept_nahs']):,} nah + "
            f"{int(res['total_cold_swept_sats']):,} BTC sats"
        )

    if res.get("warnings"):
        print("\nReminders:")
        for w in res["warnings"]:
            print(f"  [NOTE] {w}")
    if res.get("errors"):
        print("\nIssues to Fix:")
        for e in res["errors"]:
            print(f"  [ERROR] {e}")


def _print_backup_summary(res):
    kb = round(int(res["sealed_bytes"]) / 1024.0, 1)
    print(f"=== Encrypted Station Backup Saved (v{STATION_VERSION}) ===")
    print(f"Backup File        : {res['backup_path']} ({kb} KB)")
    print(f"Created At         : {_fmt_ts_utc(res['created_at'])}")
    print(f"Vault Address      : {res['vault_address']}")
    print(f"2-of-2 Key Address : {res['channel_station_address']}")
    print("Keep this backup file and your 12+ character passphrase safe offline.")


def _print_restore_summary(res):
    print("=== Encrypted Station Backup Restored ===")
    print(f"Backup Timestamp   : {_fmt_ts_utc(res['backup_created_at'])}")
    print(f"Restored Key File  : {res['key_path']}")
    print(f"Restored Database  : {res['db_path']}")
    print(f"Vault Address      : {res['vault_address']}")
    print("Automatic Post-Restore Safety Protections Armed:")
    print(f"  - Pocket payment counters advanced by +{int(res['nonce_jump']):,} to block stale replay signatures")
    print(f"  - {int(res['frozen_channels']):,} active 2-of-2 account(s) paused for safe direct Bitcoin exit")
    print(f"  - Automatic Cold profit sweeps paused until {_fmt_ts_utc(res['restore_hold_until'])}")


def _print_withdraw_all_summary(res):
    print("=== Cold Savings Wallet Sweep Summary ===")
    if res["status"] == "NOTHING_TO_WITHDRAW":
        print("Result             : Nothing confirmed and unreserved to sweep right now.")
    else:
        print(f"Result             : Broadcasted {int(res['batch_count'])} Bitcoin transaction(s)")
    print(f"Cold Wallet        : {res['cold_address']}")
    print(f"Swept to Cold      : {int(res['swept_nah']):,} nah + {int(res['swept_sats']):,} BTC sats")
    print(f"Bitcoin Miner Fees : {int(res['total_fee_sats']):,} sats")
    print(
        f"Protected in Vault : {int(res['protected_por_liabilities_nah']):,} user Pocket nah + "
        f"{int(res['kept_sats']):,} emergency fee sats"
    )
    pend_n = int(res.get("pending_unconfirmed_nah", 0))
    pend_s = int(res.get("pending_unconfirmed_sats", 0))
    if pend_n > 0 or pend_s > 0:
        print(
            f"Pending In Mempool : {pend_n:,} nah + {pend_s:,} BTC sats awaiting 3 confirmations "
            f"(re-run after 3 blocks to sweep remaining change)"
        )
    for idx, txid in enumerate(res.get("txids") or (), 1):
        print(f"  Batch #{idx} TxID    : {txid}")


def _print_verify_backing_summary(res):
    verdict = "VERIFIED (100% 1-FOR-1 BACKED)" if res["verified"] else "VERIFICATION FAILED"
    print(f"=== 1-for-1 Bitcoin Vault Backing Audit: {verdict} ===")
    print(f"Summary            : {res['note']}")
    print(f"Audited Source     : {res['station_source']}")
    print(f"Wallet Address     : {res['address']}")
    print(f"Your Verified nah  : {int(res['account_liability_nah']):,} nah")
    print(
        f"All User Pockets   : {int(res['por_total_liabilities_nah']):,} nah "
        f"({int(res['por_leaf_count']):,} funded account(s))"
    )
    vault_lbl = (
        f"{int(res['verified_vault_nahs']):,} nah (verified on Bitcoin at 3+ confirmations)"
        if res["onchain_vault_verified"]
        else f"{int(res['verified_vault_nahs']):,} nah"
    )
    own_lbl = "verified" if res.get("vault_ownership_verified") else "FAILED"
    print(f"Station Vault nah  : {vault_lbl}")
    print(f"Vault Address      : {res['vault_address']} (ownership proof: {own_lbl})")
    print(f"Balance Proof ID   : {res['por_root_hex']} ({_fmt_ts_utc(res['por_root_ts'])})")


# === 4. 3-PROMPT SETUP, LIVE SERVER RUNNER & STREAMLINED CLI ENTRYPOINT ===
def _read_backup_passphrase(confirm=False):
    env_pw = os.environ.get("NAH_BACKUP_PASSPHRASE", "")
    if env_pw:
        if len(env_pw) < MIN_PASSPHRASE_CHARS:
            raise ValueError(f"Backup passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")
        return env_pw
    if not sys.stdin.isatty():
        raise ValueError(
            "Set NAH_BACKUP_PASSPHRASE in the environment when running --backup or --restore non-interactively"
        )
    pw1 = getpass.getpass(f"Enter backup passphrase (at least {MIN_PASSPHRASE_CHARS} characters): ")
    if len(pw1) < MIN_PASSPHRASE_CHARS:
        raise ValueError(f"Backup passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")
    if confirm:
        pw2 = getpass.getpass("Confirm backup passphrase: ")
        if pw1 != pw2:
            raise ValueError("Passphrases did not match — backup aborted")
    return pw1


def _run_3_prompt_interactive_setup(env_path, existing_cfg, json_mode=False):
    """Typo-resilient 3-question everyday-English setup wizard (non-interactive when piped or --json)."""
    opts = {"env_path": env_path}
    if sys.stdin.isatty() and not json_mode:
        print(f"=== nah Micro-Bank Station v{STATION_VERSION} Quick 3-Step Setup ===")
        cur_cold = "" if existing_cfg.cold_address == DEFAULT_COLD_ADDRESS else existing_cfg.cold_address
        while True:
            p1 = input(
                f"1. Cold Savings Wallet bc1p address (receives 100% of surplus profits) [{cur_cold or 'set later'}]: "
            ).strip()
            if not p1:
                break
            if p1.lower() in ("later", "skip", "none"):
                if cur_cold:
                    opts["cold_address"] = DEFAULT_COLD_ADDRESS
                break
            try:
                opts["cold_address"] = validate_distinct_user_p2tr(
                    p1, (BEACON_ADDRESS,), field_name="Cold Savings Wallet address"
                )
                break
            except ValueError as exc:
                print(f"   [Note] {exc} — try again or press Enter to keep [{cur_cold or 'set later'}].")

        cur_pub = existing_cfg.public_url
        while True:
            p2 = input(
                f"2. Public HTTPS URL (optional, or type 'none' for private/local mode) [{cur_pub or 'private/local'}]: "
            ).strip()
            if not p2:
                eff_pub = cur_pub
                break
            if p2.lower() in ("none", "private", "local", "off"):
                opts["public_url"] = "none"
                opts["proxy_mode"] = "direct"
                eff_pub = ""
                break
            try:
                norm_pub = normalize_peer_station_url(
                    p2, allow_loopback_http=existing_cfg.allow_loopback_peers
                )
                opts["public_url"] = norm_pub
                eff_pub = norm_pub
                break
            except ValueError as exc:
                print(f"   [Note] {exc} — try again, type 'none' for private mode, or press Enter.")

        if eff_pub and "public_url" in opts and opts.get("proxy_mode") != "direct":
            def_pm = (
                "cloudflare"
                if (existing_cfg.trust_cf_connecting_ip or not cur_pub)
                else ("caddy" if existing_cfg.trust_local_proxy else "direct")
            )
            while True:
                pm = input(
                    f"   HTTPS connection mode (cloudflare / caddy / direct) [{def_pm}]: "
                ).strip().lower()
                if not pm:
                    opts["proxy_mode"] = def_pm
                    break
                if pm in ("cloudflare", "caddy", "direct"):
                    opts["proxy_mode"] = pm
                    break
                print("   [Note] Choose 'cloudflare', 'caddy', or 'direct'.")

        cur_exp_lbl = existing_cfg.explorer_api or "none (local node mode)"
        while True:
            p3 = input(
                f"3. Bitcoin Timechain & Nah Explorer URL (or 'none' for local node mode) [{cur_exp_lbl}]: "
            ).strip()
            if not p3:
                break
            if p3.lower() in ("none", "off", "false", "disabled", "local"):
                opts["explorer_api"] = "none"
                break
            try:
                opts["explorer_api"] = validate_upstream_base_url(p3)
                break
            except ValueError as exc:
                print(
                    f"   [Note] {exc} — enter a valid https:// or http:// URL, "
                    "type 'none' for local node mode, or press Enter."
                )
        print("")

    return setup_station_data(opts)


def run_station_server(cfg):
    """Auto-bootstraps on first launch, reconciles startup spends, starts 4 workers & serves HTTP/1.1."""
    boot_res = ensure_station_bootstrapped(cfg)
    if boot_res is not None:
        print(
            f"Initialized fresh Station files ({boot_res['key_path']} & {boot_res['db_path']}).\n"
            f"  Save an offline backup now : python3 nah_back_station.py --backup station.nahbkp\n"
            f"  Edit economic settings in  : {boot_res['env_path'] or DEFAULT_ENV_FILE}",
            flush=True,
        )

    with open_station_stack(cfg, sync_startup=True, fail_on_sync_error=False) as (bank, _, worker):
        httpd = BoundedStationHTTPServer(bank)
        shutdown_event = threading.Event()
        worker_threads = start_background_workers(worker, shutdown_event)

        def _handle_sig(signum, frame):
            _ = (signum, frame)
            if not shutdown_event.is_set():
                shutdown_event.set()
                httpd.wake_idle_connections()
                threading.Thread(target=httpd.shutdown, name="nah-shutdown", daemon=True).start()

        prev_int = prev_term = None
        if threading.current_thread() is threading.main_thread():
            prev_int = signal.signal(signal.SIGINT, _handle_sig)
            prev_term = signal.signal(signal.SIGTERM, _handle_sig)

        listen_hp = format_http_host_port(cfg.host, httpd.server_address[1])
        cold_lbl = (
            bank.cold_address
            if bank.cold_address != DEFAULT_COLD_ADDRESS
            else "(not set — run --setup to enable automatic profit sweeps)"
        )
        print(
            f"nah Micro-Bank Station v{STATION_VERSION} listening on http://{listen_hp}{API_PREFIX}\n"
            f"  Vault Address : {bank.vault_address}\n"
            f"  Cold Wallet   : {cold_lbl}\n"
            f"  Explorer API  : {cfg.explorer_api or '(local node mode)'}",
            flush=True,
        )

        try:
            httpd.serve_forever(poll_interval=0.25)
        except KeyboardInterrupt:
            shutdown_event.set()
        finally:
            shutdown_event.set()
            if prev_int is not None:
                signal.signal(signal.SIGINT, prev_int)
            if prev_term is not None:
                signal.signal(signal.SIGTERM, prev_term)
            try:
                httpd.server_close()
            finally:
                for t in worker_threads:
                    t.join(timeout=3.0)


def build_cli_parser():
    p = argparse.ArgumentParser(
        prog="nah_back_station.py",
        description=(
            f"nah Micro-Bank Station v{STATION_VERSION} — "
            "Set-Up-Once 1-for-1 Bitcoin Vault & 2-of-2 Self-Custody Server"
        ),
    )
    p.add_argument(
        "--env", default=DEFAULT_ENV_FILE,
        help=f"Path to Station configuration file (default: {DEFAULT_ENV_FILE})",
    )
    p.add_argument(
        "--setup", action="store_true",
        help="Run the 3-step setup wizard (or edit nah_station.env directly as nah appreciates)",
    )
    p.add_argument(
        "--status", action="store_true",
        help="Show live Station readiness, 1-for-1 Vault backing, BTC reserves, and harvest totals",
    )
    p.add_argument(
        "--backup", metavar="BACKUP_FILE", default=None,
        help="Save an encrypted Station backup file (safe to run while Station is online)",
    )
    p.add_argument(
        "--restore", metavar="BACKUP_FILE", default=None,
        help="Restore an encrypted Station backup file (Station server must be stopped)",
    )
    p.add_argument(
        "--withdraw-all", action="store_true",
        help="Sweep all unreserved Vault nah and BTC sats to your Cold Savings Wallet (Station server must be stopped)",
    )
    p.add_argument(
        "--verify-backing", metavar="BC1P_ADDRESS", default=None,
        help="Verify 1-for-1 Bitcoin Vault backing and signed balance proof for a bc1p wallet address",
    )
    p.add_argument(
        "--station-url", default="",
        help="Remote Station HTTPS URL to audit with --verify-backing",
    )
    p.add_argument(
        "--offline", action="store_true",
        help="Skip live Bitcoin explorer probes during --status or local --verify-backing",
    )
    p.add_argument(
        "--force", action="store_true",
        help="Allow --restore to replace existing files, or ignore 7-day unattributed deposit hold on --withdraw-all",
    )
    p.add_argument(
        "--json", action="store_true",
        help="Output machine-readable JSON",
    )
    return p


def _resolve_cli_paths(args):
    """Anchors --env and relative Station paths to the --env directory when run from outside /opt/nah-core."""
    try:
        orig_cwd = os.getcwd()
    except OSError:
        orig_cwd = ""
    orig_writable = bool(orig_cwd and os.access(orig_cwd, os.W_OK | os.X_OK))

    raw_env = os.path.expanduser(str(args.env or DEFAULT_ENV_FILE))
    if os.path.isabs(raw_env):
        env_abs = os.path.abspath(raw_env)
    elif orig_cwd:
        cand_env = os.path.abspath(os.path.join(orig_cwd, raw_env))
        script_env = os.path.join(os.path.dirname(os.path.abspath(__file__)), raw_env)
        if not os.path.exists(cand_env) and not orig_writable and os.path.exists(script_env):
            env_abs = script_env
        else:
            env_abs = cand_env
    else:
        env_abs = os.path.join(os.path.dirname(os.path.abspath(__file__)), raw_env)
    env_dir = os.path.dirname(env_abs)

    bkp_abs = args.backup
    if bkp_abs:
        raw_b = os.path.expanduser(str(bkp_abs))
        if os.path.isabs(raw_b):
            bkp_abs = os.path.abspath(raw_b)
        elif orig_writable:
            bkp_abs = os.path.abspath(os.path.join(orig_cwd, raw_b))
        else:
            bkp_abs = os.path.abspath(os.path.join(env_dir, raw_b))

    rst_abs = args.restore
    if rst_abs:
        raw_r = os.path.expanduser(str(rst_abs))
        if os.path.isabs(raw_r):
            rst_abs = os.path.abspath(raw_r)
        else:
            cand_orig = os.path.abspath(os.path.join(orig_cwd, raw_r)) if orig_cwd else ""
            rst_abs = (
                cand_orig
                if (cand_orig and os.path.exists(cand_orig))
                else os.path.abspath(os.path.join(env_dir, raw_r))
            )

    return orig_cwd, env_abs, env_dir, bkp_abs, rst_abs


def main(argv=None):
    parser = build_cli_parser()
    args = parser.parse_args(argv)
    orig_cwd, env_abs, env_dir, bkp_abs, rst_abs = _resolve_cli_paths(args)
    switched_cwd = False

    try:
        if env_dir and os.path.isdir(env_dir) and env_dir != orig_cwd:
            try:
                os.chdir(env_dir)
                switched_cwd = True
            except OSError:
                pass

        cfg = StationConfig(env_path=env_abs)

        if args.setup:
            res = _run_3_prompt_interactive_setup(env_abs, cfg, json_mode=bool(args.json))
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                _print_setup_summary(res)
            return 0

        if args.status:
            res = collect_station_status(cfg, probe_network=(not args.offline))
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                _print_status_summary(res)
            return 0 if res["ok"] else 1

        if bkp_abs:
            pw = _read_backup_passphrase(confirm=True)
            res = export_sealed_station_backup(cfg.key_path, cfg.db_path, bkp_abs, pw)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                _print_backup_summary(res)
            return 0

        if rst_abs:
            pw = _read_backup_passphrase(confirm=False)
            res = import_unsealed_station_backup(
                rst_abs, cfg.key_path, cfg.db_path, pw, overwrite=args.force, cfg=cfg
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                _print_restore_summary(res)
            return 0

        if args.withdraw_all:
            if is_station_db_locked(cfg.db_path):
                raise ValueError("Stop the running Station server before running --withdraw-all")
            with open_station_stack(cfg, sync_startup=True, fail_on_sync_error=True) as (bank, _, _):
                res = bank.withdraw_all_to_cold(ignore_unclaimed_holds=bool(args.force))
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                _print_withdraw_all_summary(res)
            return 0

        if args.verify_backing:
            res = verify_account_por_cli(
                cfg, args.verify_backing,
                station_url=args.station_url,
                verify_onchain=(bool(args.station_url) or not args.offline),
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                _print_verify_backing_summary(res)
            return 0 if res["verified"] else 1

        run_station_server(cfg)
        return 0
    except (KeyboardInterrupt, EOFError):
        print("", file=sys.stderr)
        return 130
    except ValueError as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}))
        else:
            print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    finally:
        if switched_cwd and orig_cwd:
            try:
                os.chdir(orig_cwd)
            except OSError:
                pass


__all__ = [
    "BoundedStationHTTPServer", "HTTP_READ_LIMIT_PER_MIN",
    "HTTP_WORKER_THREADS", "HTTP_WRITE_LIMIT_PER_MIN",
    "KEEPALIVE_IDLE_TIMEOUT_SEC", "MAX_STD_POST_BODY_BYTES",
    "MAX_TX_POST_BODY_BYTES", "StationHTTPRequestHandler", "build_cli_parser",
    "classify_api_error", "dispatch_station_http_request", "main",
    "open_station_stack", "run_station_server", "verify_account_por_cli",
]


if __name__ == "__main__":
    sys.exit(main())
