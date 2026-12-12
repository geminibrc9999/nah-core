#!/usr/bin/env python3
"""
nah_back_station.py (v8.0 — HTTP/1.1 Server, Pre-Body DoS Guards & Operator CLI)
Production HTTP/1.1 server and operator command-line entrypoint for the nah
Micro-Bank Station: bounded thread-pool HTTP/1.1 listener with TCP_NODELAY,
16-request and 50%-load-shedding keep-alive control, 10-second wall-clock
request deadlines, GET/HEAD read support, multi-header-hardened reverse-proxy
client-IP resolution (supporting PROXY_IP_HEADER pinning), IPv6 /64 per-subnet
read/write/health rate limits, pre-body POST route, size, and rate-limit
rejection (including Expect: 100-continue), RFC 7230 smuggling guards, uniform
plain-English JSON error payloads, graceful signal shutdown, and operator CLI
commands (--setup, --status, --backup, --restore, --announce-beacon,
--withdraw-all, --print-systemd).
Requires Files 1, 2, 7, 9, and 12..15.
"""

import argparse
import concurrent.futures
import http.server
import json
import signal
import socket
import sys
import threading
import time
import urllib.parse

from nah_back_keys import (
    DEFAULT_ENV_FILE, STATION_VERSION, VAULT_EMERGENCY_SATS,
    load_existing_autonomous_keys, load_or_init_autonomous_keys,
    parse_strict_int, zero_wipe_bytes,
)
from nah_back_rules import (
    BoundedLRUBuckets, normalize_rate_limit_ip, parse_ip_literal,
    parse_strict_json, safe_pos_float, sanitize_log_str,
)
from nah_back_storage import StationDB
from nah_back_network import BitcoinNahNode
from nah_back_guard import StationSafetyGuard
from nah_back_worker import StationWorker, start_background_workers
from nah_back_bank import StationBank
from nah_back_setup import (
    collect_station_status, create_sealed_station_backup, is_station_db_locked,
    load_station_config, render_systemd_service_unit,
    resolve_backup_passphrase, restore_sealed_station_backup,
    setup_station_data,
)

# ==============================================================================
# IMMUTABLE HTTP TRANSPORT, KEEP-ALIVE & RATE-LIMIT CONSTANTS
# ==============================================================================
MAX_HTTP_BODY_BYTES = 1_048_576
MAX_REQUEST_URL_CHARS = 2_048
MAX_HTTP_HEADERS = 64
MAX_QUERY_PARAMS = 32
MAX_CHUNKED_CHUNKS = 256

REQUEST_SOCKET_TIMEOUT_SEC = 5.0
REQUEST_TOTAL_DEADLINE_SEC = 10.0
MAX_KEEPALIVE_REQUESTS_PER_CONN = 16

HTTP_READ_LIMIT_PER_MIN = 240
HTTP_WRITE_LIMIT_PER_MIN = 120
HTTP_HEALTH_LIMIT_PER_MIN = 600

_POST_ROUTE_METHODS = {
    "/station/v1/quote": "get_quote",
    "/station/v1/pocket/pay": "execute_pocket_pay",
    "/station/v1/pocket/deposit": "register_pocket_deposit",
    "/station/v1/pocket/htlc/lock": "lock_pocket_htlc",
    "/station/v1/pocket/htlc/claim": "claim_pocket_htlc",
    "/station/v1/pocket/htlc/cancel": "cancel_pocket_htlc",
    "/station/v1/pocket/withdraw/prepare": "prepare_pocket_withdraw",
    "/station/v1/pocket/withdraw/finalize": "finalize_pocket_withdraw",
    "/station/v1/pocket/withdraw/cancel": "cancel_pocket_withdraw",
    "/station/v1/pocket/withdraw/sponsored": "execute_sponsored_withdraw",
    "/station/v1/channel/open/presign": "presign_channel_open",
    "/station/v1/channel/open/inbound": "prepare_inbound_channel_open",
    "/station/v1/channel/open/dual": "prepare_inbound_channel_open",
    "/station/v1/channel/open/cancel": "cancel_inbound_channel_open",
    "/station/v1/channel/open/inbound/cancel": "cancel_inbound_channel_open",
    "/station/v1/channel/open/confirm": "confirm_channel_open",
    "/station/v1/channel/session": "request_channel_session",
    "/station/v1/channel/pay": "execute_channel_to_pocket",
    "/station/v1/channel/refill": "refill_channel_from_pocket",
    "/station/v1/channel/htlc/add": "channel_add_htlc",
    "/station/v1/channel/htlc/resolve": "channel_settle_or_timeout_htlc",
    "/station/v1/channel/htlc/settle": "channel_settle_or_timeout_htlc",
    "/station/v1/channel/close": "cooperative_close_channel",
    "/station/v1/channel/refund": "refund_unactivated_deposit",
    "/station/v1/channel/backups": "export_signed_channel_backups",
    "/station/v1/peers/announce": "receive_peer_announcement",
    "/station/v1/bridges/register": "register_bridge_quote",
    "/station/v1/bridges/accept": "accept_bridge_htlc",
}

_STATIC_GET_ONLY_ROUTES = frozenset((
    "/healthz",
    "/station/v1/healthz",
    "/info",
    "/station/v1/info",
    "/station/v1/peers",
    "/station/v1/bridges",
))

_PREFIX_GET_ONLY_ROUTES = (
    "/station/v1/state/",
    "/station/v1/coins/",
    "/station/v1/utxos/",
    "/station/v1/receipt/",
    "/station/v1/htlc/preimage/",
    "/station/v1/htlc/",
    "/station/v1/preimage/",
    "/station/v1/channel/next_revpub/",
    "/station/v1/channel/revpub/",
)

_UNAVAILABLE_MARKERS = (
    "catching up with",
    "finishing its initial",
    "still syncing",
    "temporarily unavailable",
    "temporarily paused",
    "spend check unavailable",
    "safety watcher is refreshing",
    "background service is refreshing",
    "busy in the current bitcoin block",
    "busy confirming on bitcoin",
)


class _PayloadTooLargeError(ValueError):
    """Raised when an HTTP request body exceeds MAX_HTTP_BODY_BYTES."""


def _set_tcp_nodelay(sock):
    if sock is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except (OSError, AttributeError):
        pass


# === 1. UNIFORM ERROR PAYLOADS, STATUS CLASSIFICATION & CLIENT IP GUARDS ===
def _error_payload(error_code, message):
    """Builds a uniform JSON error dict where 'error' and 'message' are always plain English."""
    code_s = (
        sanitize_log_str(error_code or "INVALID_REQUEST", 48)
        .upper()
        .replace(" ", "_")
        .replace("-", "_")
    )
    msg_s = sanitize_log_str(message or "Request could not be completed", 320)
    return {
        "ok": False,
        "error": msg_s,
        "message": msg_s,
        "error_code": code_s,
        "station_version": STATION_VERSION,
    }


def classify_api_error(exc_or_msg):
    """Maps a domain ValueError into (http_status_int, machine_error_code, plain_english_message)."""
    raw_msg = str(exc_or_msg or "").strip() or "Invalid request"
    clean_msg = sanitize_log_str(raw_msg, 320)
    low = clean_msg.lower()

    if "cooldown active" in low:
        return (429, "COOLDOWN_ACTIVE", clean_msg)
    if "too many requests" in low or "rate limit" in low:
        return (429, "RATE_LIMITED", clean_msg)

    is_missing_resource = (
        "not found on bitcoin" not in low
        and (
            "not found" in low
            or ("no matching " in low and " found" in low)
            or ("no prepared " in low and " found" in low)
            or ("no pending " in low and " found" in low)
        )
    )
    if is_missing_resource:
        return (404, "NOT_FOUND", clean_msg)

    if any(marker in low for marker in _UNAVAILABLE_MARKERS):
        return (503, "STATION_UNAVAILABLE", clean_msg)

    return (400, "INVALID_REQUEST", clean_msg)


def _is_trusted_proxy_ip(ip_obj, trusted_networks):
    if ip_obj is None:
        return False
    for net in (trusted_networks or ()):
        if ip_obj.version == net.version and ip_obj in net:
            return True
    return False


def _get_header_values_ci(headers, target_name):
    """Returns all non-empty values for target_name in wire order (preventing multi-header shadowing)."""
    if headers is None:
        return []
    if hasattr(headers, "get_all"):
        raw_vals = headers.get_all(target_name) or ()
        return [str(v).strip() for v in raw_vals if str(v).strip()]
    if hasattr(headers, "items"):
        want_low = str(target_name).lower()
        return [
            str(v).strip()
            for k, v in headers.items()
            if str(k).lower() == want_low and str(v).strip()
        ]
    return []


def _extract_single_ip_header(headers, target_name):
    vals = _get_header_values_ci(headers, target_name)
    if not vals:
        return None
    last_line = vals[-1]
    if "," in last_line:
        return None
    return parse_ip_literal(last_line)


def _extract_xff_client_ip(headers, trusted_nets):
    """Walks all X-Forwarded-For header lines right-to-left, halting on malformed tokens."""
    vals = _get_header_values_ci(headers, "X-Forwarded-For")
    if not vals:
        return ""
    joined = ", ".join(vals)
    last_trusted = None
    saw_invalid = False
    for tok in reversed(joined.split(",")):
        s = tok.strip()
        if not s:
            continue
        hop_obj = parse_ip_literal(s)
        if hop_obj is None:
            saw_invalid = True
            break
        if not _is_trusted_proxy_ip(hop_obj, trusted_nets):
            return hop_obj.compressed
        last_trusted = hop_obj
    if not saw_invalid and last_trusted is not None:
        return last_trusted.compressed
    return ""


def resolve_client_ip(remote_ip, headers=None, cfg=None):
    """Extracts the connecting client IP behind trusted proxies, honoring PROXY_IP_HEADER pinning."""
    raw_rem = str(remote_ip or "127.0.0.1").strip()
    rem_obj = parse_ip_literal(raw_rem)
    fallback_ip = rem_obj.compressed if rem_obj is not None else (raw_rem or "unknown")
    if (
        cfg is None
        or not bool(getattr(cfg, "trust_proxy_headers", False))
        or headers is None
        or not _is_trusted_proxy_ip(rem_obj, getattr(cfg, "trusted_proxies", ()))
    ):
        return fallback_ip

    trusted_nets = getattr(cfg, "trusted_proxies", ())
    mode = str(getattr(cfg, "proxy_ip_header", "AUTO") or "AUTO").strip().upper()

    if mode == "CF-CONNECTING-IP":
        cf_obj = _extract_single_ip_header(headers, "CF-Connecting-IP")
        return cf_obj.compressed if cf_obj is not None else fallback_ip

    if mode == "X-REAL-IP":
        xri_obj = _extract_single_ip_header(headers, "X-Real-IP")
        return xri_obj.compressed if xri_obj is not None else fallback_ip

    if mode == "X-FORWARDED-FOR":
        xff_ip = _extract_xff_client_ip(headers, trusted_nets)
        return xff_ip if xff_ip else fallback_ip

    # AUTO: right-to-left X-Forwarded-For first (safe across Cloudflare Tunnel, Caddy & standard Nginx),
    # falling back to CF-Connecting-IP then X-Real-IP when X-Forwarded-For is absent.
    xff_ip = _extract_xff_client_ip(headers, trusted_nets)
    if xff_ip:
        return xff_ip

    cf_obj = _extract_single_ip_header(headers, "CF-Connecting-IP")
    if cf_obj is not None:
        return cf_obj.compressed

    xri_obj = _extract_single_ip_header(headers, "X-Real-IP")
    if xri_obj is not None:
        return xri_obj.compressed

    return fallback_ip


def _normalize_request_path(raw_path):
    parts = urllib.parse.urlsplit(str(raw_path or "/"))
    clean_path = (parts.path or "/").rstrip("/") or "/"
    return clean_path, parts.query


def _is_known_get_only_route(clean_path):
    if clean_path in _STATIC_GET_ONLY_ROUTES:
        return True
    if clean_path.startswith("/station/v1/channel/") and clean_path.endswith("/next_revpub"):
        seg = clean_path[len("/station/v1/channel/") : -len("/next_revpub")].strip("/")
        return bool(seg and "/" not in seg)
    for pref in _PREFIX_GET_ONLY_ROUTES:
        if clean_path.startswith(pref):
            seg = clean_path[len(pref) :]
            if seg and "/" not in seg:
                return True
    return False


def _parse_bounded_query_params(raw_query):
    if not raw_query:
        return {}
    pairs = urllib.parse.parse_qsl(
        raw_query, keep_blank_values=False, encoding="utf-8", errors="strict"
    )
    if len(pairs) > MAX_QUERY_PARAMS:
        raise ValueError("Request URL contains too many query parameters")
    return {k.strip(): v.strip() for k, v in pairs if k.strip()}


def make_http_rate_limiters():
    return {
        "read_b": BoundedLRUBuckets(),
        "write_b": BoundedLRUBuckets(),
        "health_b": BoundedLRUBuckets(),
    }


# === 2. PURE HTTP REQUEST DISPATCHER ===
def dispatch_station_http_request(
    bank,
    method,
    raw_path,
    raw_body=b"",
    client_ip="127.0.0.1",
    headers=None,
    rate_limiters=None,
    _pre_checked_write_limit=False,
):
    """Routes an HTTP request to StationBank and returns (status_code, json_dict_or_None)."""
    raw_p = str(raw_path or "/")
    if len(raw_p) > MAX_REQUEST_URL_CHARS:
        return (
            414,
            _error_payload("URI_TOO_LONG", "Request URL exceeds the maximum allowed length"),
        )

    m = str(method or "GET").strip().upper()
    if m == "OPTIONS":
        return (204, None)

    clean_path, raw_query = _normalize_request_path(raw_p)
    eff_ip = resolve_client_ip(client_ip, headers=headers, cfg=bank.cfg)
    rl_key = normalize_rate_limit_ip(eff_ip)

    try:
        # 1. Health endpoint (dedicated per-subnet bucket, GET & HEAD supported)
        if clean_path in ("/healthz", "/station/v1/healthz"):
            if m not in ("GET", "HEAD"):
                return (
                    405,
                    _error_payload("METHOD_NOT_ALLOWED", "Use GET or HEAD for this Station endpoint"),
                )
            if rate_limiters is not None and not rate_limiters["health_b"].check_and_record(
                rl_key, HTTP_HEALTH_LIMIT_PER_MIN
            ):
                return (
                    429,
                    _error_payload(
                        "RATE_LIMITED",
                        "Too many health check requests — wait a moment and try again",
                    ),
                )
            payload = bank.get_healthz()
            return ((200 if bool(payload.get("ok", False)) else 503), payload)

        # 2. Read-only GET & HEAD endpoints
        if m in ("GET", "HEAD"):
            if rate_limiters is not None and not rate_limiters["read_b"].check_and_record(
                rl_key, HTTP_READ_LIMIT_PER_MIN
            ):
                return (
                    429,
                    _error_payload(
                        "RATE_LIMITED", "Too many requests — wait a moment and try again"
                    ),
                )
            query_params = _parse_bounded_query_params(raw_query)

            if clean_path in ("/station/v1/info", "/info"):
                return (200, bank.get_info())
            if clean_path == "/station/v1/quote":
                return (200, bank.get_quote(query_params))
            if clean_path == "/station/v1/peers":
                return (200, bank.get_peers(query_params))
            if clean_path == "/station/v1/bridges":
                return (200, bank.get_bridges(query_params))

            if clean_path.startswith("/station/v1/state/"):
                seg = urllib.parse.unquote(clean_path[len("/station/v1/state/") :])
                if seg and "/" not in seg:
                    return (200, bank.get_address_state(seg))

            for coins_pref in ("/station/v1/coins/", "/station/v1/utxos/"):
                if clean_path.startswith(coins_pref):
                    seg = urllib.parse.unquote(clean_path[len(coins_pref) :])
                    if seg and "/" not in seg:
                        return (200, bank.get_address_utxos(seg, query_params))

            if clean_path.startswith("/station/v1/receipt/"):
                seg = urllib.parse.unquote(clean_path[len("/station/v1/receipt/") :])
                if seg and "/" not in seg:
                    return (200, bank.get_receipt(seg))

            for htlc_pref in (
                "/station/v1/htlc/preimage/",
                "/station/v1/htlc/",
                "/station/v1/preimage/",
            ):
                if clean_path.startswith(htlc_pref):
                    seg = urllib.parse.unquote(clean_path[len(htlc_pref) :])
                    if seg and "/" not in seg:
                        return (200, bank.get_htlc_preimage(seg))

            for rev_pref in (
                "/station/v1/channel/next_revpub/",
                "/station/v1/channel/revpub/",
            ):
                if clean_path.startswith(rev_pref):
                    seg = urllib.parse.unquote(clean_path[len(rev_pref) :])
                    if seg and "/" not in seg:
                        return (200, bank.get_channel_next_revpub(seg))

            if clean_path.startswith("/station/v1/channel/") and clean_path.endswith("/next_revpub"):
                seg = urllib.parse.unquote(
                    clean_path[len("/station/v1/channel/") : -len("/next_revpub")].strip("/")
                )
                if seg and "/" not in seg:
                    return (200, bank.get_channel_next_revpub(seg))

            if clean_path in _POST_ROUTE_METHODS:
                return (
                    405,
                    _error_payload("METHOD_NOT_ALLOWED", "Use POST for this Station endpoint"),
                )
            return (
                404,
                _error_payload("NOT_FOUND", "Station API endpoint was not found"),
            )

        # 3. Authenticated / state-changing POST endpoints
        if m == "POST":
            method_name = _POST_ROUTE_METHODS.get(clean_path)
            if method_name is None:
                if _is_known_get_only_route(clean_path):
                    return (
                        405,
                        _error_payload("METHOD_NOT_ALLOWED", "Use GET for this Station endpoint"),
                    )
                return (
                    404,
                    _error_payload("NOT_FOUND", "Station API endpoint was not found"),
                )

            if (
                rate_limiters is not None
                and not _pre_checked_write_limit
                and not rate_limiters["write_b"].check_and_record(
                    rl_key, HTTP_WRITE_LIMIT_PER_MIN
                )
            ):
                return (
                    429,
                    _error_payload(
                        "RATE_LIMITED", "Too many requests — wait a moment and try again"
                    ),
                )

            if isinstance(raw_body, dict):
                body_obj = raw_body
            else:
                raw_b = (
                    raw_body.encode("utf-8")
                    if isinstance(raw_body, str)
                    else bytes(raw_body or b"")
                )
                if len(raw_b) > MAX_HTTP_BODY_BYTES:
                    return (
                        413,
                        _error_payload(
                            "PAYLOAD_TOO_LARGE",
                            f"Request body exceeds the {MAX_HTTP_BODY_BYTES:,}-byte safety limit",
                        ),
                    )
                body_obj = parse_strict_json(raw_b)

            handler_fn = getattr(bank, method_name)
            return (200, handler_fn(body_obj))

        return (
            405,
            _error_payload(
                "METHOD_NOT_ALLOWED",
                f"HTTP method {sanitize_log_str(m, 16)} is not supported on this Station",
            ),
        )
    except ValueError as exc:
        st_code, err_code, err_msg = classify_api_error(exc)
        return (st_code, _error_payload(err_code, err_msg))
    except Exception:
        return (
            500,
            _error_payload(
                "INTERNAL_ERROR",
                "Station encountered an unexpected internal error — try again shortly",
            ),
        )


# === 3. BOUNDED THREAD-POOL HTTP/1.1 SERVER & PRE-BODY DOS-GUARDED HANDLER ===
class BoundedStationHTTPServer(http.server.HTTPServer):
    """Bounded worker-pool HTTP/1.1 server with TCP_NODELAY, 16-request & >50%-load keep-alive shedding."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def __init__(
        self,
        server_address,
        RequestHandlerClass,
        *,
        bank,
        max_workers=None,
        rate_limiters=None,
    ):
        host_s = str(server_address[0] or "").strip()
        ip_obj = parse_ip_literal(host_s)
        if (ip_obj is not None and ip_obj.version == 6) or (":" in host_s and ip_obj is None):
            self.address_family = socket.AF_INET6
        else:
            self.address_family = socket.AF_INET

        self.bank = bank
        self.max_workers = max(
            2, int(max_workers if max_workers is not None else bank.cfg.max_http_workers)
        )
        self.rate_limiters = (
            rate_limiters if rate_limiters is not None else make_http_rate_limiters()
        )
        self.max_keepalive_requests = MAX_KEEPALIVE_REQUESTS_PER_CONN
        self.request_socket_timeout_sec = REQUEST_SOCKET_TIMEOUT_SEC
        self.request_total_deadline_sec = REQUEST_TOTAL_DEADLINE_SEC

        self._active_lock = threading.Lock()
        self._active_workers = 0
        self._shutting_down = False
        self._queue_sem = threading.BoundedSemaphore(self.max_workers * 2)
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=self.max_workers, thread_name_prefix="nah-http"
        )
        try:
            super().__init__(server_address, RequestHandlerClass)
        except BaseException:
            self._pool.shutdown(wait=False, cancel_futures=True)
            raise

    def server_bind(self):
        if self.address_family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
            host_s = str(self.server_address[0] or "").strip().strip("[]")
            if host_s in ("", "::"):
                try:
                    self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                except OSError:
                    pass
        super().server_bind()

    def active_worker_count(self):
        with self._active_lock:
            return int(self._active_workers)

    def should_keep_alive(self, req_count):
        """Caps keep-alive at max_keepalive_requests & closes idle keep-alive above 50% pool load."""
        if self._shutting_down:
            return False
        if int(req_count) >= int(self.max_keepalive_requests):
            return False
        with self._active_lock:
            active = self._active_workers
        return (active * 2) <= int(self.max_workers)

    def process_request(self, request, client_address):
        if self._shutting_down or not self._queue_sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        _set_tcp_nodelay(request)
        try:
            self._pool.submit(self._process_request_worker, request, client_address)
        except RuntimeError:
            self._queue_sem.release()
            self.shutdown_request(request)

    def _process_request_worker(self, request, client_address):
        with self._active_lock:
            self._active_workers += 1
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            with self._active_lock:
                self._active_workers = max(0, self._active_workers - 1)
            self.shutdown_request(request)
            self._queue_sem.release()

    def handle_error(self, request, client_address):
        _ = (request, client_address)
        exc = sys.exc_info()[1]
        if isinstance(
            exc,
            (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError, socket.timeout, OSError),
        ):
            return

    def server_close(self):
        self._shutting_down = True
        try:
            super().server_close()
        finally:
            self._pool.shutdown(wait=False, cancel_futures=True)


class StationHTTPRequestHandler(http.server.BaseHTTPRequestHandler):
    """HTTP/1.1 handler enforcing pre-body POST gates, smuggling checks & 10s wall-clock deadlines."""

    protocol_version = "HTTP/1.1"
    server_version = f"nah-station/{STATION_VERSION}"
    sys_version = ""

    def setup(self):
        super().setup()
        self._conn_req_count = 0
        self._req_deadline_mono = 0.0
        self._post_precheck_ok = False
        if self.connection is not None:
            _set_tcp_nodelay(self.connection)
            self.connection.settimeout(float(self.server.request_socket_timeout_sec))

    def log_message(self, format, *args):
        _ = (format, args)

    def _refresh_socket_deadline(self):
        rem = self._req_deadline_mono - time.monotonic()
        if rem <= 0.0:
            raise TimeoutError("Request exceeded the 10-second wall-clock deadline")
        if self.connection is not None:
            sock_to = min(float(self.server.request_socket_timeout_sec), max(0.05, rem))
            self.connection.settimeout(sock_to)
        return rem

    def _client_wants_close(self):
        hdrs = getattr(self, "headers", None)
        conn_h = ", ".join(_get_header_values_ci(hdrs, "Connection")).lower() if hdrs is not None else ""
        tokens = {t.strip() for t in conn_h.split(",") if t.strip()}
        if "close" in tokens:
            return True
        req_ver = getattr(self, "request_version", "HTTP/1.0")
        if req_ver < "HTTP/1.1" and "keep-alive" not in tokens:
            return True
        return False

    def _send_json_response(self, status_code, payload, force_close=False, head_only=False):
        code = int(status_code)
        is_head = bool(head_only or str(getattr(self, "command", "")).upper() == "HEAD")
        body_b = (
            b""
            if (code == 204 or payload is None)
            else json.dumps(payload, separators=(",", ":")).encode("utf-8")
        )
        should_close = (
            bool(force_close)
            or self._client_wants_close()
            or not self.server.should_keep_alive(self._conn_req_count)
        )
        self.close_connection = should_close

        try:
            self.send_response(code)
            if code != 204:
                self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body_b)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept")
            if should_close:
                self.send_header("Connection", "close")
            else:
                rem_reqs = max(
                    0, int(self.server.max_keepalive_requests) - int(self._conn_req_count)
                )
                idle_sec = max(1, int(self.server.request_socket_timeout_sec))
                self.send_header("Connection", "keep-alive")
                self.send_header("Keep-Alive", f"timeout={idle_sec}, max={rem_reqs}")
            self.end_headers()
            if body_b and not is_head:
                self.wfile.write(body_b)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            self.close_connection = True

    def send_error(self, code, message=None, explain=None):
        """Overrides stdlib HTML error pages so malformed HTTP requests also return uniform JSON."""
        _ = explain
        st = int(code)
        if st == 414:
            err_code = "URI_TOO_LONG"
            msg = "Request URL exceeds the maximum allowed length"
        elif st == 413:
            err_code = "PAYLOAD_TOO_LARGE"
            msg = f"Request body exceeds the {MAX_HTTP_BODY_BYTES:,}-byte safety limit"
        elif st == 408:
            err_code = "REQUEST_TIMEOUT"
            msg = "Request timed out — check your connection and try again"
        elif st in (405, 501):
            st = 405
            err_code = "METHOD_NOT_ALLOWED"
            msg = "HTTP method is not supported on this Station endpoint"
        elif st == 431:
            st = 400
            err_code = "INVALID_REQUEST"
            msg = "Request headers exceed the maximum allowed size"
        else:
            st = 400 if 400 <= st < 500 else 500
            err_code = "INVALID_REQUEST" if st == 400 else "INTERNAL_ERROR"
            msg = sanitize_log_str(message or "Invalid HTTP request", 200)
        self._send_json_response(st, _error_payload(err_code, msg), force_close=True)

    def handle_one_request(self):
        self._post_precheck_ok = False
        try:
            if self.connection is not None:
                idle_to = min(
                    float(self.server.request_socket_timeout_sec),
                    float(self.server.request_total_deadline_sec),
                )
                self.connection.settimeout(max(0.05, idle_to))

            t_read_start = time.monotonic()
            self.raw_requestline = self.rfile.readline(65537)
            if not self.raw_requestline:
                self.close_connection = True
                return

            now_m = time.monotonic()
            total_dl = float(self.server.request_total_deadline_sec)
            if self._conn_req_count == 0:
                self._req_deadline_mono = t_read_start + total_dl
            else:
                self._req_deadline_mono = now_m + total_dl
            self._conn_req_count += 1

            if len(self.raw_requestline) > 65536:
                self.requestline = ""
                self.request_version = "HTTP/1.1"
                self.command = ""
                self._send_json_response(
                    414,
                    _error_payload("URI_TOO_LONG", "Request URL exceeds the maximum allowed length"),
                    force_close=True,
                )
                return

            self._refresh_socket_deadline()
            if not self.parse_request():
                self.close_connection = True
                return
            self._refresh_socket_deadline()

            cmd = str(self.command or "").upper()
            if cmd == "GET":
                self.do_GET()
            elif cmd == "HEAD":
                self.do_HEAD()
            elif cmd == "POST":
                self.do_POST()
            elif cmd == "OPTIONS":
                self.do_OPTIONS()
            else:
                self._send_json_response(
                    405,
                    _error_payload(
                        "METHOD_NOT_ALLOWED",
                        f"HTTP method {sanitize_log_str(cmd, 16)} is not supported on this Station",
                    ),
                    force_close=True,
                )
        except (TimeoutError, socket.timeout):
            if getattr(self, "raw_requestline", b""):
                try:
                    self._send_json_response(
                        408,
                        _error_payload(
                            "REQUEST_TIMEOUT",
                            "Request timed out — check your connection and try again",
                        ),
                        force_close=True,
                    )
                except Exception:
                    pass
            self.close_connection = True
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            self.close_connection = True

    def _validate_framing_headers(self):
        """Enforces header caps & RFC 7230 Content-Length / Transfer-Encoding smuggling rules."""
        if len(self.headers) > MAX_HTTP_HEADERS:
            self._send_json_response(
                400,
                _error_payload("INVALID_REQUEST", "Request contains too many HTTP headers"),
                force_close=True,
            )
            return None

        te_vals = self.headers.get_all("Transfer-Encoding") or []
        cl_vals = self.headers.get_all("Content-Length") or []
        if te_vals and cl_vals:
            self._send_json_response(
                400,
                _error_payload(
                    "INVALID_REQUEST",
                    "Request cannot include both Transfer-Encoding and Content-Length headers",
                ),
                force_close=True,
            )
            return None

        if te_vals:
            te_norm = ",".join(v.strip().lower() for v in te_vals)
            if te_norm != "chunked":
                self._send_json_response(
                    400,
                    _error_payload("INVALID_REQUEST", "Unsupported Transfer-Encoding header"),
                    force_close=True,
                )
                return None
            return ("CHUNKED", 0)

        if len(cl_vals) > 1:
            self._send_json_response(
                400,
                _error_payload("INVALID_REQUEST", "Duplicate Content-Length headers are not allowed"),
                force_close=True,
            )
            return None

        if cl_vals:
            raw_cl = cl_vals[0].strip()
            if not raw_cl.isdigit():
                self._send_json_response(
                    400,
                    _error_payload("INVALID_REQUEST", "Invalid Content-Length header"),
                    force_close=True,
                )
                return None
            cl_int = int(raw_cl, 10)
            if cl_int > MAX_HTTP_BODY_BYTES:
                self._send_json_response(
                    413,
                    _error_payload(
                        "PAYLOAD_TOO_LARGE",
                        f"Request body exceeds the {MAX_HTTP_BODY_BYTES:,}-byte safety limit",
                    ),
                    force_close=True,
                )
                return None
            return ("LENGTH", cl_int)

        return ("NONE", 0)

    def _precheck_post_request(self):
        """Validates URL length, POST route, framing & IP write rate limit BEFORE reading rfile."""
        self._refresh_socket_deadline()
        if str(self.command or "").upper() != "POST":
            self._send_json_response(
                405,
                _error_payload(
                    "METHOD_NOT_ALLOWED",
                    f"HTTP method {sanitize_log_str(self.command, 16)} is not supported on this Station",
                ),
                force_close=True,
            )
            return False

        if len(str(self.path or "")) > MAX_REQUEST_URL_CHARS:
            self._send_json_response(
                414,
                _error_payload("URI_TOO_LONG", "Request URL exceeds the maximum allowed length"),
                force_close=True,
            )
            return False

        clean_path, _ = _normalize_request_path(self.path)
        if clean_path not in _POST_ROUTE_METHODS:
            if _is_known_get_only_route(clean_path):
                self._send_json_response(
                    405,
                    _error_payload("METHOD_NOT_ALLOWED", "Use GET for this Station endpoint"),
                    force_close=True,
                )
            else:
                self._send_json_response(
                    404,
                    _error_payload("NOT_FOUND", "Station API endpoint was not found"),
                    force_close=True,
                )
            return False

        framing = self._validate_framing_headers()
        if framing is None:
            return False

        eff_ip = resolve_client_ip(
            self.client_address[0], headers=self.headers, cfg=self.server.bank.cfg
        )
        rl_key = normalize_rate_limit_ip(eff_ip)
        if not self.server.rate_limiters["write_b"].check_and_record(
            rl_key, HTTP_WRITE_LIMIT_PER_MIN
        ):
            self._send_json_response(
                429,
                _error_payload(
                    "RATE_LIMITED", "Too many requests — wait a moment and try again"
                ),
                force_close=True,
            )
            return False

        self._post_framing = framing
        self._post_precheck_ok = True
        return True

    def handle_expect_100(self):
        """Gates Expect: 100-continue on pre-body URL, route, size & IP rate-limit checks."""
        if not self._precheck_post_request():
            return False
        self.send_response_only(100)
        self.end_headers()
        self.wfile.flush()
        return True

    def _read_exact_bytes(self, n_bytes):
        rem = int(n_bytes)
        chunks = []
        while rem > 0:
            self._refresh_socket_deadline()
            part = self.rfile.read(min(65536, rem))
            if not part:
                raise ValueError("Incomplete HTTP request body")
            chunks.append(part)
            rem -= len(part)
        return b"".join(chunks)

    def _read_bounded_body(self):
        mode, cl_int = getattr(self, "_post_framing", ("NONE", 0))
        if mode == "NONE":
            return b""
        if mode == "LENGTH":
            return self._read_exact_bytes(cl_int) if cl_int > 0 else b""

        # Bounded HTTP/1.1 chunked Transfer-Encoding reader
        buf = bytearray()
        chunk_count = 0
        while True:
            chunk_count += 1
            if chunk_count > MAX_CHUNKED_CHUNKS:
                raise ValueError("Chunked request exceeded maximum chunk count")
            self._refresh_socket_deadline()
            hdr_line = self.rfile.readline(258)
            if not hdr_line or not hdr_line.endswith(b"\n") or len(hdr_line) > 256:
                raise ValueError("Invalid chunked encoding header")
            size_tok = hdr_line.split(b";", 1)[0].strip()
            if not size_tok or len(size_tok) > 8:
                raise ValueError("Invalid chunk size in request body")
            try:
                c_size = int(size_tok, 16)
            except ValueError:
                raise ValueError("Invalid chunk size in request body")
            if c_size < 0:
                raise ValueError("Invalid chunk size in request body")
            if c_size == 0:
                for _ in range(16):
                    self._refresh_socket_deadline()
                    tr = self.rfile.readline(4098)
                    if not tr or tr in (b"\r\n", b"\n"):
                        return bytes(buf)
                raise ValueError("Chunked request contains too many trailer lines")
            if (len(buf) + c_size) > MAX_HTTP_BODY_BYTES:
                raise _PayloadTooLargeError("Request body exceeds safety limit")
            buf.extend(self._read_exact_bytes(c_size))
            crlf = self._read_exact_bytes(2)
            if crlf != b"\r\n":
                raise ValueError("Malformed chunk boundary in request body")

    def do_OPTIONS(self):
        self._send_json_response(204, None)

    def do_GET(self):
        if len(self.headers) > MAX_HTTP_HEADERS:
            self._send_json_response(
                400,
                _error_payload("INVALID_REQUEST", "Request contains too many HTTP headers"),
                force_close=True,
            )
            return
        status_code, payload = dispatch_station_http_request(
            self.server.bank,
            "GET",
            self.path,
            raw_body=b"",
            client_ip=self.client_address[0],
            headers=self.headers,
            rate_limiters=self.server.rate_limiters,
        )
        self._send_json_response(status_code, payload)

    def do_HEAD(self):
        if len(self.headers) > MAX_HTTP_HEADERS:
            self._send_json_response(
                400,
                _error_payload("INVALID_REQUEST", "Request contains too many HTTP headers"),
                force_close=True,
                head_only=True,
            )
            return
        status_code, payload = dispatch_station_http_request(
            self.server.bank,
            "HEAD",
            self.path,
            raw_body=b"",
            client_ip=self.client_address[0],
            headers=self.headers,
            rate_limiters=self.server.rate_limiters,
        )
        self._send_json_response(status_code, payload, head_only=True)

    def do_POST(self):
        if not self._post_precheck_ok and not self._precheck_post_request():
            return
        try:
            body_bytes = self._read_bounded_body()
        except _PayloadTooLargeError:
            self._send_json_response(
                413,
                _error_payload(
                    "PAYLOAD_TOO_LARGE",
                    f"Request body exceeds the {MAX_HTTP_BODY_BYTES:,}-byte safety limit",
                ),
                force_close=True,
            )
            return
        except (TimeoutError, socket.timeout):
            self._send_json_response(
                408,
                _error_payload(
                    "REQUEST_TIMEOUT",
                    "Request timed out — check your connection and try again",
                ),
                force_close=True,
            )
            return
        except ValueError as exc:
            self._send_json_response(
                400,
                _error_payload("INVALID_REQUEST", sanitize_log_str(exc, 200)),
                force_close=True,
            )
            return

        status_code, payload = dispatch_station_http_request(
            self.server.bank,
            "POST",
            self.path,
            raw_body=body_bytes,
            client_ip=self.client_address[0],
            headers=self.headers,
            rate_limiters=self.server.rate_limiters,
            _pre_checked_write_limit=True,
        )
        self._send_json_response(status_code, payload)


def create_station_http_server(bank, host=None, port=None, max_workers=None):
    eff_host = bank.cfg.host if host is None else str(host)
    eff_port = int(bank.cfg.port) if port is None else int(port)
    return BoundedStationHTTPServer(
        (eff_host, eff_port),
        StationHTTPRequestHandler,
        bank=bank,
        max_workers=max_workers,
    )


# === 4. STATION STACK BOOTSTRAP & DAEMON RUNNER ===
def open_station_stack(cfg, auto_init_keys=True, **node_mocks):
    """Initializes keys, StationDB, BitcoinNahNode, StationBank, SafetyGuard & Worker cleanly."""
    ch_priv = v_priv = rev_seed = None
    db = node = bank = None
    try:
        if auto_init_keys:
            ch_priv, v_priv, rev_seed = load_or_init_autonomous_keys(cfg.key_path)
        else:
            ch_priv, v_priv, rev_seed = load_existing_autonomous_keys(cfg.key_path)

        db = StationDB(cfg.db_path, read_only=False, cfg=cfg)
        node = BitcoinNahNode(cfg, **node_mocks)
        bank = StationBank(cfg, db, node, ch_priv, v_priv, rev_seed)
        guard = StationSafetyGuard(bank)
        bank.safety_guard = guard
        worker = StationWorker(bank, safety_guard=guard)
        bank.worker = worker
        return bank, guard, worker
    except BaseException:
        if bank is not None:
            bank.close()
        else:
            if db is not None:
                db.close()
            if node is not None:
                node.close()
        raise
    finally:
        zero_wipe_bytes(ch_priv)
        zero_wipe_bytes(v_priv)
        zero_wipe_bytes(rev_seed)


def run_station_server(cfg, output_fn=print):
    """Starts the HTTP/1.1 listener and 4 background loops with clean signal shutdown."""
    bank, guard, worker = open_station_stack(cfg, auto_init_keys=True)
    shutdown_event = threading.Event()
    httpd = None
    threads = []
    try:
        try:
            if not bank._startup_vault_synced:
                worker.sync_vault_startup_spends()
            else:
                worker.sync_vault_and_prune(force=False)
                guard.run_safety_guard_pass()
        except Exception as exc:
            output_fn(
                f"[STARTUP] Continuing startup while Bitcoin explorer sync finishes ({sanitize_log_str(exc, 120)})"
            )

        httpd = create_station_http_server(bank)
        bound_host, bound_port = httpd.server_address[0], httpd.server_address[1]
        threads = start_background_workers(worker, shutdown_event)

        def _trigger_shutdown(signum, frame):
            _ = (signum, frame)
            if not shutdown_event.is_set():
                shutdown_event.set()
                threading.Thread(target=httpd.shutdown, daemon=True).start()

        prev_handlers = {}
        if threading.current_thread() is threading.main_thread():
            for sig_name in ("SIGINT", "SIGTERM"):
                sig_obj = getattr(signal, sig_name, None)
                if sig_obj is not None:
                    prev_handlers[sig_obj] = signal.getsignal(sig_obj)
                    signal.signal(sig_obj, _trigger_shutdown)

        host_disp = f"[{bound_host}]" if ":" in str(bound_host) else str(bound_host)
        output_fn(f"nah Micro-Bank Station v{STATION_VERSION} listening on http://{host_disp}:{bound_port}")
        output_fn(f"  Vault Deposit Address : {bank.vault_address}")
        output_fn(f"  2-of-2 Account Key    : {bank.channel_pubkey32.hex()}")
        if cfg.public_url:
            output_fn(f"  Public Station URL    : {cfg.public_url}")
        if cfg.cold_address_configured:
            output_fn(f"  Cold Savings Wallet   : {bank.cold_address}")
        else:
            output_fn("  Cold Savings Wallet   : (not set yet — set STATION_COLD_ADDRESS in nah_station.env)")

        try:
            httpd.serve_forever(poll_interval=0.5)
        except KeyboardInterrupt:
            shutdown_event.set()
        finally:
            shutdown_event.set()
            for sig_obj, prev_h in prev_handlers.items():
                try:
                    signal.signal(sig_obj, prev_h)
                except Exception:
                    pass
    finally:
        shutdown_event.set()
        if httpd is not None:
            try:
                httpd.server_close()
            except Exception:
                pass
        for t in threads:
            t.join(timeout=3.0)
        bank.close()


# === 5. HUMAN-READABLE OPERATOR CLI FORMATTERS & ENTRYPOINT ===
def _print_setup_human(res, output_fn=print):
    output_fn(f"=== nah Micro-Bank Station v{res['station_version']} Ready ===")
    output_fn(f"Config file          : {res['env_file']}")
    output_fn(f"Master key (0600)    : {res['key_path']}")
    output_fn(f"Database file        : {res['db_path']}")
    output_fn(f"Vault Address        : {res['vault_address']}")
    output_fn(f"2-of-2 Account Key   : {res['channel_station_pubkey']}")
    output_fn(
        f"Cold Savings Wallet  : {res['cold_address'] or '(not set — edit STATION_COLD_ADDRESS in nah_station.env)'}"
    )
    if res.get("public_url"):
        output_fn(f"Public Station URL   : {res['public_url']}")
    output_fn("")
    output_fn("Next steps:")
    output_fn(
        f"  1. Back up your Station encrypted key & data: python3 nah_back_station.py --backup station.nahbkp"
    )
    output_fn(
        f"  2. Fund your Vault address ({res['vault_address']}) with at least "
        f"{int(res['recommended_initial_sats']):,} plain BTC sats and "
        f"{int(res['recommended_initial_nahs']):,} nah."
    )
    if res.get("server_running"):
        output_fn(
            "  3. Restart your running Station to apply changes: sudo systemctl restart nah-station"
        )
    else:
        output_fn("  3. Start your Station: python3 nah_back_station.py")


def _print_status_human(rep, output_fn=print):
    raw_st = str(rep.get("status") or "UNKNOWN")
    is_day1_unfunded = bool(
        raw_st == "LOW_FEE_SATS"
        and (
            bool(rep.get("initial_funding_needed"))
            or (
                int(rep.get("vault_nahs", 0)) == 0
                and int(rep.get("usable_sats", 0)) == 0
                and int(rep.get("trusted_mempool_sats", 0)) == 0
            )
        )
    )
    st_disp = (
        "LOW_FEE_SATS (INITIAL VAULT DEPOSIT NEEDED)"
        if is_day1_unfunded
        else raw_st
    )
    run_disp = "RUNNING" if rep.get("server_running") else "STOPPED"

    output_fn(f"=== nah Micro-Bank Station v{rep['station_version']} Status ===")
    output_fn(f"Server Process       : {run_disp}")
    output_fn(f"Health Status        : {st_disp}")
    output_fn(f"Summary              : {rep.get('status_note', '')}")

    if not rep.get("key_exists", False):
        return

    output_fn("")
    output_fn(f"Vault Address        : {rep.get('vault_address', '')}")
    output_fn(
        f"Cold Savings Wallet  : {rep.get('cold_address') or '(not set — set STATION_COLD_ADDRESS in nah_station.env)'}"
    )
    if rep.get("public_url"):
        output_fn(f"Public Station URL   : {rep['public_url']}")
    output_fn("")
    output_fn("Vault Backing & Working Reserves:")
    output_fn(f"  Vault nah total              : {int(rep.get('vault_nahs', 0)):,} nah")
    output_fn(f"  1-for-1 user Pocket balances : {int(rep.get('pocket_liabilities_nahs', 0)):,} nah")
    output_fn(f"  Free unallocated Vault nah   : {int(rep.get('free_unallocated_nahs', 0)):,} nah")
    output_fn(f"  2-of-2 account Station nah   : {int(rep.get('channel_station_nahs', 0)):,} nah")
    output_fn(
        f"  Plain-BTC fee reserve        : {int(rep.get('usable_sats', 0)):,} confirmed sats"
        + (
            f" (+ {int(rep.get('trusted_mempool_sats', 0)):,} confirming sats)"
            if int(rep.get("trusted_mempool_sats", 0)) > 0
            else ""
        )
    )
    output_fn(
        f"  Active accounts              : {int(rep.get('active_pockets', 0)):,} Pockets | "
        f"{int(rep.get('active_channels', 0)):,} 2-of-2 accounts"
    )
    output_fn("")
    output_fn("Fee Harvest & Cold Savings Sweeps:")
    output_fn(
        f"  30-day earned fees           : {int(rep.get('earned_operator_fees_30d_nah', 0)):,} nah | "
        f"{int(rep.get('earned_ceremony_sats_30d', 0)):,} sats"
    )
    output_fn(
        f"  Lifetime earned fees         : {int(rep.get('lifetime_earned_fee_nah', 0)):,} nah | "
        f"{int(rep.get('lifetime_earned_fee_sats', 0)):,} sats"
    )
    output_fn(
        f"  Total swept to Cold Wallet   : {int(rep.get('total_cold_swept_nahs', 0)):,} nah | "
        f"{int(rep.get('total_cold_swept_sats', 0)):,} sats"
    )

    pf = rep.get("preflight")
    if isinstance(pf, dict):
        output_fn("")
        if pf.get("synced"):
            output_fn(
                f"Bitcoin Sync         : SYNCED (Bitcoin block {int(pf.get('btc_tip_height', 0)):,}, "
                f"explorer block {int(pf.get('nah_tip_height', 0)):,})"
            )
        elif pf.get("error"):
            output_fn(f"Bitcoin Sync         : OFFLINE ({pf['error']})")
        else:
            output_fn("Bitcoin Sync         : CATCHING UP")

    for err_s in (rep.get("errors") or ()):
        output_fn(f"[ERROR] {err_s}")
    for warn_s in (rep.get("warnings") or ()):
        output_fn(f"[NOTE]  {warn_s}")


def _print_withdraw_all_human(res, output_fn=print):
    output_fn(f"=== Cold Savings Wallet Sweep ({res['status']}) ===")
    output_fn(f"Cold Savings Wallet  : {res['cold_address']}")
    output_fn(f"Batches broadcast    : {int(res['batch_count'])}")
    output_fn(f"Swept surplus nah    : {int(res['swept_nah']):,} nah")
    output_fn(f"Swept surplus BTC    : {int(res['swept_sats']):,} sats")
    output_fn(f"Bitcoin network fees : {int(res['total_fee_sats']):,} sats")
    output_fn(
        f"Protected user Pocket nah kept in Vault : {int(res['protected_por_liabilities_nah']):,} nah (1-for-1 backed)"
    )
    output_fn(
        f"Protected emergency BTC fee reserve     : {int(res['kept_sats']):,} sats"
    )
    for idx, txid in enumerate(res.get("txids") or (), start=1):
        output_fn(f"  Batch #{idx} txid : {txid}")
    if int(res.get("pending_unconfirmed_nah", 0)) > 0 or int(res.get("pending_unconfirmed_sats", 0)) > 0:
        output_fn(
            f"Note: {int(res.get('pending_unconfirmed_nah', 0)):,} nah and "
            f"{int(res.get('pending_unconfirmed_sats', 0)):,} sats are still confirming on Bitcoin "
            f"(3 confirmations required before sweeping)."
        )


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="nah_back_station.py",
        description=(
            f"nah Micro-Bank Station v{STATION_VERSION} — self-custody 2-of-2 & 1-for-1 Vault-backed "
            f"Bitcoin micro-payment server."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"nah Micro-Bank Station v{STATION_VERSION}"
    )
    parser.add_argument(
        "--env", default=DEFAULT_ENV_FILE,
        help=f"Path to Station configuration file (default: {DEFAULT_ENV_FILE})",
    )
    parser.add_argument("--host", default=None, help="Override local HTTP bind address")
    parser.add_argument("--port", type=int, default=None, help="Override local HTTP port")
    parser.add_argument(
        "--json", action="store_true",
        help="Format command output as JSON",
    )

    # Operator lifecycle & maintenance commands
    parser.add_argument(
        "--setup", action="store_true",
        help="Create or update Station keys, database, and nah_station.env configuration",
    )
    parser.add_argument(
        "--non-interactive", "-y", action="store_true",
        help="Run --setup without interactive terminal prompts",
    )
    parser.add_argument(
        "--status", action="store_true",
        help="Show Station Vault backing, BTC fee reserves, earned fees, and sync health",
    )
    parser.add_argument(
        "--no-probe", action="store_true",
        help="Skip live Bitcoin explorer check during --status or --setup",
    )
    parser.add_argument(
        "--backup", metavar="FILE", default=None,
        help="Save an encrypted backup of your Station master key, database, and config",
    )
    parser.add_argument(
        "--restore", metavar="FILE", default=None,
        help="Restore an encrypted Station backup (while the Station server is stopped)",
    )
    parser.add_argument(
        "--passphrase", default=None,
        help="Backup passphrase (prefer NAH_BACKUP_PASSPHRASE or interactive prompt to avoid shell history)",
    )
    parser.add_argument(
        "--force", action="store_true",
        help="Allow --restore to replace existing Station key and database files",
    )
    parser.add_argument(
        "--restore-env", action="store_true",
        help="Also restore nah_station.env from the encrypted backup file",
    )
    parser.add_argument(
        "--announce-beacon", action="store_true",
        help="Publish your Station's public HTTPS URL to the Bitcoin peer directory",
    )
    parser.add_argument(
        "--withdraw-all", action="store_true",
        help=(
            f"Sweep all surplus Vault nah and BTC sats to your Cold Savings Wallet while keeping "
            f"1-for-1 user Pocket nah and the {VAULT_EMERGENCY_SATS:,}-sat emergency BTC fee reserve protected"
        ),
    )
    parser.add_argument(
        "--feerate", type=float, default=None,
        help="Optional Bitcoin network fee rate in sats/vByte for --withdraw-all or --announce-beacon",
    )
    parser.add_argument(
        "--keep-sats", type=int, default=None,
        help="Optional plain-BTC fee reserve in sats to keep in the Vault during --withdraw-all",
    )
    parser.add_argument(
        "--ignore-unclaimed-holds", action="store_true",
        help="Include unattributed 7-day Vault deposits when running --withdraw-all",
    )
    parser.add_argument(
        "--print-systemd", action="store_true",
        help="Print a ready-to-install systemd service unit for 24/7 operation",
    )
    parser.add_argument(
        "--service-user", default=None,
        help="Linux user account for --print-systemd",
    )

    # Setup value flags
    parser.add_argument("--cold-address", default=None, help="Set Cold Savings bc1p wallet address")
    parser.add_argument("--public-url", default=None, help="Set public Station HTTPS URL")
    parser.add_argument("--explorer-api", default=None, help="Set Bitcoin & nah explorer URL")
    parser.add_argument("--send-fee-ppm", type=int, default=None, help="Set payment fee (nah per million)")
    parser.add_argument("--dual-open-fee-sats", type=int, default=None, help="Set shared account open fee in sats")
    parser.add_argument("--l1-exit-fee-sats", type=int, default=None, help="Set Bitcoin withdrawal service fee in sats")
    parser.add_argument(
        "--sponsored-nah-per-ksat", type=int, default=None,
        help="Set zero-BTC withdrawal rate in nah per 1,000 BTC sats (0 to turn off)",
    )
    parser.add_argument(
        "--auto-announce-beacon", action="store_true", default=None,
        help="Enable automatic Bitcoin directory announcement once Vault bond is funded",
    )
    return parser


def _require_offline_for_cli_tx(cfg, cmd_label):
    if is_station_db_locked(cfg.db_path):
        raise ValueError(
            f"Stop the running Station server before running {cmd_label} "
            f"(for example: sudo systemctl stop nah-station)"
        )


def main(argv=None, output_fn=print):
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        # 1. Setup wizard / config update
        if args.setup:
            has_flag_overrides = any(
                v is not None
                for v in (
                    args.cold_address, args.public_url, args.explorer_api,
                    args.send_fee_ppm, args.dual_open_fee_sats,
                    args.l1_exit_fee_sats, args.sponsored_nah_per_ksat,
                    args.auto_announce_beacon, args.host, args.port,
                )
            )
            use_interactive = bool(
                not args.non_interactive
                and not args.json
                and not has_flag_overrides
                and sys.stdin is not None
                and sys.stdin.isatty()
            )
            extra = {}
            if args.host is not None:
                extra["STATION_HOST"] = args.host
            if args.port is not None:
                extra["STATION_PORT"] = str(args.port)

            res = setup_station_data(
                env_file=args.env,
                cold_address=args.cold_address,
                public_url=args.public_url,
                explorer_api=args.explorer_api,
                send_fee_ppm=args.send_fee_ppm,
                dual_open_fee_sats=args.dual_open_fee_sats,
                l1_exit_fee_sats=args.l1_exit_fee_sats,
                sponsored_nah_per_ksat=args.sponsored_nah_per_ksat,
                auto_announce_beacon=args.auto_announce_beacon,
                extra_env=extra,
                interactive=use_interactive,
                output_fn=output_fn,
                probe_network=(not bool(args.no_probe)),
            )
            if args.json:
                output_fn(json.dumps(res, indent=2))
            else:
                _print_setup_human(res, output_fn=output_fn)
            return 0

        cfg = load_station_config(
            env_file=args.env, include_os_env=True, host=args.host, port=args.port
        )

        # 2. Print systemd unit
        if args.print_systemd:
            unit_txt = render_systemd_service_unit(cfg, service_user=args.service_user)
            output_fn(unit_txt)
            return 0

        # 3. Read-only Station status
        if args.status:
            rep = collect_station_status(cfg, probe_network=(not bool(args.no_probe)))
            if args.json:
                output_fn(json.dumps(rep, indent=2))
            else:
                _print_status_human(rep, output_fn=output_fn)
            return 0

        # 4. Hot-safe encrypted backup
        if args.backup:
            pw = resolve_backup_passphrase(
                args.passphrase, confirm=(args.passphrase is None), prompt_label="Backup"
            )
            res = create_sealed_station_backup(cfg, args.backup, pw)
            if args.json:
                output_fn(json.dumps(res, indent=2))
            else:
                output_fn(
                    f"Encrypted Station backup saved to {res['backup_path']} "
                    f"({int(res['bytes_written']):,} bytes, Vault {res['vault_address']})."
                )
            return 0

        # 5. Offline encrypted restore
        if args.restore:
            pw = resolve_backup_passphrase(
                args.passphrase, confirm=False, prompt_label="Restore"
            )
            res = restore_sealed_station_backup(
                cfg, args.restore, pw,
                restore_env=bool(args.restore_env),
                force=bool(args.force),
            )
            if args.json:
                output_fn(json.dumps(res, indent=2))
            else:
                output_fn(f"Station backup restored for Vault {res['vault_address']}.")
                output_fn(
                    f"  Safety protections armed: +{int(res['nonce_jump']):,} Pocket step jump, "
                    f"{int(res['frozen_channels'])} 2-of-2 account(s) paused for safe Bitcoin exit, "
                    f"and 24-hour Cold-sweep pause active."
                )
            return 0

        # 6. Manual Bitcoin directory announcement
        if args.announce_beacon:
            _require_offline_for_cli_tx(cfg, "--announce-beacon")
            rate = safe_pos_float(args.feerate) if args.feerate is not None else None
            if args.feerate is not None and rate is None:
                raise ValueError("Bitcoin network fee rate (--feerate) must be a positive number")
            bank, guard, worker = open_station_stack(cfg, auto_init_keys=False)
            try:
                if not bank._startup_vault_synced:
                    worker.sync_vault_startup_spends()
                else:
                    worker.sync_vault_and_prune(force=True)
                    guard.run_safety_guard_pass()
                res = bank.announce_l1_beacon(feerate_sat_vb=rate)
            finally:
                bank.close()
            if args.json:
                output_fn(json.dumps(res, indent=2))
            else:
                if res.get("already_announced"):
                    output_fn(f"Public URL {res['public_url']} is already published on the Bitcoin directory.")
                else:
                    output_fn(
                        f"Published {res['public_url']} to Bitcoin directory (txid: {res['txid']}, fee: {res['fee_sats']} sats)."
                    )
            return 0

        # 7. Sweep surplus Vault funds to Cold Savings Wallet
        if args.withdraw_all:
            _require_offline_for_cli_tx(cfg, "--withdraw-all")
            rate = safe_pos_float(args.feerate) if args.feerate is not None else None
            if args.feerate is not None and rate is None:
                raise ValueError("Bitcoin network fee rate (--feerate) must be a positive number")
            keep_s = (
                parse_strict_int(args.keep_sats, "Kept BTC reserve (--keep-sats)", 0)
                if args.keep_sats is not None else None
            )
            bank, guard, worker = open_station_stack(cfg, auto_init_keys=False)
            try:
                if not bank._startup_vault_synced:
                    worker.sync_vault_startup_spends()
                else:
                    worker.sync_vault_and_prune(force=True)
                    guard.run_safety_guard_pass()
                res = bank.withdraw_all_to_cold(
                    feerate_sat_vb=rate,
                    keep_emergency_sats=keep_s,
                    ignore_unclaimed_holds=bool(args.ignore_unclaimed_holds),
                )
            finally:
                bank.close()
            if args.json:
                output_fn(json.dumps(res, indent=2))
            else:
                _print_withdraw_all_human(res, output_fn=output_fn)
            return 0

        # 8. Default: start 24/7 HTTP/1.1 Station daemon
        run_station_server(cfg, output_fn=output_fn)
        return 0
    except ValueError as exc:
        err_msg = sanitize_log_str(exc, 320)
        if args.json:
            output_fn(json.dumps(_error_payload("CLI_ERROR", err_msg)))
        else:
            print(f"Error: {err_msg}", file=sys.stderr)
        return 1


__all__ = [
    "BoundedStationHTTPServer", "HTTP_HEALTH_LIMIT_PER_MIN",
    "HTTP_READ_LIMIT_PER_MIN", "HTTP_WRITE_LIMIT_PER_MIN",
    "MAX_CHUNKED_CHUNKS", "MAX_HTTP_BODY_BYTES", "MAX_HTTP_HEADERS",
    "MAX_KEEPALIVE_REQUESTS_PER_CONN", "MAX_QUERY_PARAMS",
    "MAX_REQUEST_URL_CHARS", "REQUEST_SOCKET_TIMEOUT_SEC",
    "REQUEST_TOTAL_DEADLINE_SEC", "StationHTTPRequestHandler",
    "_POST_ROUTE_METHODS", "_error_payload", "build_arg_parser",
    "classify_api_error", "create_station_http_server",
    "dispatch_station_http_request", "main", "make_http_rate_limiters",
    "open_station_stack", "resolve_client_ip", "run_station_server",
]


if __name__ == "__main__":
    sys.exit(main())
