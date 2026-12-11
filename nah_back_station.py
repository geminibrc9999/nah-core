#!/usr/bin/env python3
"""
nah_back_station.py (v8.0 — Zero-Admin HTTP/1.1 Keep-Alive Server & Operator CLI)
Single-command autonomous entry point, bounded-thread HTTP/1.1 keep-alive JSON
server, and WAL-direct operator CLI for the nah Micro-Bank Station:
auto-bootstraps 0600 keys and WAL SQLite on first launch, anchors default
configuration lookup to the Station directory (/opt/nah-core) from any working
directory, serves zero-admin public Pocket, 2-of-2 account, quote, and peer
directory routes with IPv6 /64 sliding rate limits and Expect: 100-continue
body guards, and provides offline-capable --setup, --status, --backup,
--restore, --withdraw-all, --announce-beacon, and --verify-backing commands.
Requires Files 1..15.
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
import urllib.parse

from nah_back_keys import (
    BEACON_ADDRESS, DEFAULT_COLD_ADDRESS, DEFAULT_ENV_FILE,
    DEFAULT_EXPLORER_API, MIN_PASSPHRASE_CHARS, STATION_VERSION,
    load_or_init_autonomous_keys, zero_wipe_bytes,
)
from nah_back_rules import (
    BoundedLRUBuckets, is_loopback_peer, normalize_peer_station_url,
    normalize_rate_limit_ip, parse_ip_literal, parse_strict_json,
    sanitize_log_str,
)
from nah_back_signing import StaleBackupStateError
from nah_back_storage import StationDB
from nah_back_network import BitcoinNahNode
from nah_back_guard import StationSafetyGuard
from nah_back_worker import StationWorker, start_background_workers
from nah_back_bank import StationBank
from nah_back_setup import (
    API_PREFIX, DEFAULT_DB_PATH, DEFAULT_HOST, DEFAULT_KEY_PATH,
    StationConfig, collect_station_status, ensure_station_bootstrapped,
    export_sealed_station_backup, format_http_host_port,
    import_unsealed_station_backup, is_station_db_locked, parse_env_file,
    setup_station_data, verify_account_por_cli,
)

# ==============================================================================
# IMMUTABLE HTTP/1.1 KEEP-ALIVE & BOUNDED THREAD-POOL CONSTANTS
# ==============================================================================
HTTP_WORKER_THREADS = 64
HTTP_LISTEN_BACKLOG = 128
HTTP_READ_LIMIT_PER_MIN = 240
HTTP_WRITE_LIMIT_PER_MIN = 120
KEEPALIVE_IDLE_TIMEOUT_SEC = 2.0
MAX_REQUEST_URL_CHARS = 8_192
MAX_STD_POST_BODY_BYTES = 65_536
MAX_TX_POST_BODY_BYTES = 1_048_576

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
_OPT_NAH_CORE_DIR = "/opt/nah-core"

_TX_POST_ROUTES = frozenset((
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


# === 1. DIRECTORY-ANCHORED CONFIG RESOLUTION & ZERO-KEY-LEAK STACK CONTEXT ===
def _dir_has_station_files(dir_path):
    if not dir_path or not os.path.isdir(dir_path):
        return False
    return any(
        os.path.exists(os.path.join(dir_path, fname))
        for fname in (DEFAULT_ENV_FILE, DEFAULT_KEY_PATH, DEFAULT_DB_PATH)
    )


def _resolve_default_env_path(explicit_env=""):
    """Anchors default nah_station.env lookup to /opt/nah-core or _SCRIPT_DIR from any working directory."""
    raw = str(explicit_env or os.environ.get("NAH_STATION_ENV") or "").strip()
    if raw:
        return os.path.abspath(os.path.expanduser(raw))

    cwd_dir = os.path.abspath(os.getcwd())
    cwd_env = os.path.join(cwd_dir, DEFAULT_ENV_FILE)
    if os.path.exists(cwd_env):
        return cwd_env

    for cand_dir in dict.fromkeys((_SCRIPT_DIR, _OPT_NAH_CORE_DIR)):
        if _dir_has_station_files(cand_dir):
            return os.path.join(cand_dir, DEFAULT_ENV_FILE)

    if os.path.isdir(_OPT_NAH_CORE_DIR) and os.access(_OPT_NAH_CORE_DIR, os.W_OK):
        return os.path.join(_OPT_NAH_CORE_DIR, DEFAULT_ENV_FILE)
    if os.access(_SCRIPT_DIR, os.W_OK):
        return os.path.join(_SCRIPT_DIR, DEFAULT_ENV_FILE)
    if os.access(cwd_dir, os.W_OK):
        return cwd_env
    return os.path.abspath(os.path.expanduser(os.path.join("~/.nah-station", DEFAULT_ENV_FILE)))


@contextlib.contextmanager
def open_station_stack(cfg, sync_startup=True, fail_on_sync_error=False, **node_mocks):
    """Initializes (bank, guard, worker), zero-wipes temporary key buffers, and closes cleanly on exit."""
    ch_priv, v_priv, rev_seed = load_or_init_autonomous_keys(cfg.key_path)
    node = None
    db = None
    bank = None
    try:
        node = BitcoinNahNode(cfg, **node_mocks)
        db = StationDB(cfg.db_path, cfg=cfg)
        bank = StationBank(cfg, db, node, ch_priv, v_priv, rev_seed)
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

    try:
        guard = StationSafetyGuard(bank)
        bank.safety_guard = guard
        worker = StationWorker(bank, safety_guard=guard)
        bank.worker = worker

        if sync_startup:
            if not getattr(bank, "_startup_vault_synced", True):
                ok = worker.sync_vault_startup_spends()
                if not ok and fail_on_sync_error:
                    raise ValueError(
                        "Initial post-restore Bitcoin Vault sync failed — check explorer or node connection"
                    )
            else:
                ok = worker.sync_vault_and_prune(force=True)
                if ok:
                    worker.heal_inflight_and_confirmations()
                elif fail_on_sync_error:
                    raise ValueError(
                        "Initial Bitcoin Vault sync failed — check explorer or node connection"
                    )
            try:
                guard.run_safety_guard_pass()
            except Exception:
                if fail_on_sync_error:
                    raise

        yield bank, guard, worker
    finally:
        bank.close()


# === 2. ZERO-ADMIN PUBLIC API ERROR CLASSIFIER & REQUEST DISPATCHER ===
def classify_api_error(err):
    """Maps exceptions or error strings to (http_status, error_code, everyday_english_message)."""
    if isinstance(err, StaleBackupStateError):
        return 409, "STALE_BACKUP_HOLD", sanitize_log_str(err, 240)

    msg = sanitize_log_str(err, 240) or "Invalid request"
    low = msg.lower()
    if "stale backup" in low:
        return 409, "STALE_BACKUP_HOLD", msg
    if "too many requests" in low or "rate limit" in low:
        return 429, "RATE_LIMITED", msg
    if "payload too large" in low or ("request body" in low and "exceed" in low):
        return 413, "PAYLOAD_TOO_LARGE", msg
    if "invalid wallet signature" in low or "clock is out of sync" in low:
        return 401, "AUTH_FAILED", msg
    if "receipt" in low and ("not found" in low or "unknown or expired" in low):
        return 404, "NOT_FOUND", msg
    if any(
        m in low for m in (
            "catching up with", "temporarily unavailable", "temporarily paused",
            "finishing its initial", "safety watcher is refreshing",
            "background service is refreshing",
        )
    ):
        return 503, "STATION_SYNCING", msg
    return 400, "BAD_REQUEST", msg


def _resolve_effective_client_ip(cfg, peer_ip, headers):
    raw_peer = str(peer_ip or "127.0.0.1").strip()
    if not getattr(cfg, "trust_local_proxy", False) or not is_loopback_peer(raw_peer):
        return raw_peer
    hdrs = headers or {}
    getter = hdrs.get if hasattr(hdrs, "get") else (lambda _k, _d="": _d)
    if getattr(cfg, "trust_cf_connecting_ip", False):
        cf_ip = str(getter("CF-Connecting-IP") or getter("cf-connecting-ip") or "").strip()
        if parse_ip_literal(cf_ip) is not None:
            return cf_ip
    xff = str(getter("X-Forwarded-For") or getter("x-forwarded-for") or "").strip()
    if xff:
        tail_ip = xff.split(",")[-1].strip()
        if parse_ip_literal(tail_ip) is not None:
            return tail_ip
    real_ip = str(getter("X-Real-IP") or getter("x-real-ip") or "").strip()
    if parse_ip_literal(real_ip) is not None:
        return real_ip
    return raw_peer


def _normalize_api_rel_path(raw_path):
    clean = str(raw_path or "/").strip() or "/"
    if clean == API_PREFIX:
        return "/"
    if clean.startswith(API_PREFIX + "/"):
        sub = clean[len(API_PREFIX) :]
        return sub.rstrip("/") or "/"
    return clean.rstrip("/") if clean != "/" else "/"


def _ensure_http_rate_buckets(bank):
    rb = getattr(bank, "_http_read_buckets", None)
    wb = getattr(bank, "_http_write_buckets", None)
    if rb is None:
        rb = BoundedLRUBuckets()
        bank._http_read_buckets = rb
    if wb is None:
        wb = BoundedLRUBuckets()
        bank._http_write_buckets = wb
    return rb, wb


def _dispatch_channel_revpub(bank, tail_str):
    parts = [urllib.parse.unquote(p).strip() for p in tail_str.split("/") if p.strip()]
    if not parts:
        raise ValueError("2-of-2 account ID is required")
    if len(parts) > 1:
        raise ValueError("Specify a single 2-of-2 account ID")
    return bank.get_channel_next_revpub(parts[0])


def dispatch_station_http_request(
    bank, method, path_with_query, raw_body=b"", headers=None, peer_ip="127.0.0.1"
):
    """Dispatches a single HTTP API request against StationBank with zero admin attack surface."""
    m = str(method or "GET").strip().upper()
    if m == "OPTIONS":
        return 204, {}

    raw_url = str(path_with_query or "/")
    if len(raw_url) > MAX_REQUEST_URL_CHARS:
        return 400, {
            "ok": False,
            "error": "Request URL exceeds maximum allowed length",
            "error_code": "BAD_REQUEST",
            "message": "Request URL exceeds maximum allowed length",
        }

    parts = urllib.parse.urlsplit(raw_url)
    rel_path = _normalize_api_rel_path(parts.path)

    # Zero HTTP admin surface: unconditionally 404 any /admin path
    if rel_path == "/admin" or rel_path.startswith("/admin/"):
        return 404, {
            "ok": False,
            "error": "NOT_FOUND",
            "error_code": "NOT_FOUND",
            "message": "Endpoint not found",
        }

    eff_ip = _resolve_effective_client_ip(bank.cfg, peer_ip, headers)
    bucket_ip = normalize_rate_limit_ip(eff_ip)
    read_b, write_b = _ensure_http_rate_buckets(bank)

    try:
        q_pairs = (
            urllib.parse.parse_qsl(parts.query, keep_blank_values=False, encoding="utf-8", errors="replace")
            if parts.query else []
        )
        if len(q_pairs) > 32:
            raise ValueError("Too many URL query parameters")
        query_dict = {k.strip(): v.strip() for k, v in q_pairs if k.strip()}

        if m in ("GET", "HEAD"):
            if rel_path not in ("/healthz", "/health"):
                if not read_b.check_and_record(bucket_ip, HTTP_READ_LIMIT_PER_MIN):
                    raise ValueError("Too many requests — wait a moment and try again")

            if rel_path in ("/healthz", "/health"):
                res = bank.get_healthz()
                return (200 if res.get("ok", False) else 503), res
            if rel_path in ("/info", "/"):
                return 200, {"ok": True, **bank.get_info()}
            if rel_path == "/quote":
                return 200, {"ok": True, **bank.get_quote(query_dict)}
            if rel_path == "/peers":
                return 200, {"ok": True, **bank.get_peers(query_dict)}
            if rel_path == "/bridges":
                return 200, {"ok": True, **bank.get_bridges(query_dict)}
            if rel_path.startswith("/state/"):
                addr = urllib.parse.unquote(rel_path[len("/state/") :]).strip("/")
                return 200, {"ok": True, **bank.get_address_state(addr)}
            if rel_path.startswith("/coins/") or rel_path.startswith("/utxos/"):
                pref = "/coins/" if rel_path.startswith("/coins/") else "/utxos/"
                addr = urllib.parse.unquote(rel_path[len(pref) :]).strip("/")
                return 200, {"ok": True, **bank.get_address_utxos(addr, query_dict)}
            if rel_path.startswith("/receipt/"):
                tid = urllib.parse.unquote(rel_path[len("/receipt/") :]).strip("/")
                return 200, {"ok": True, **bank.get_receipt(tid)}
            if rel_path.startswith("/htlc/preimage/") or rel_path.startswith("/htlc/"):
                pref = "/htlc/preimage/" if rel_path.startswith("/htlc/preimage/") else "/htlc/"
                ph = urllib.parse.unquote(rel_path[len(pref) :]).strip("/")
                return 200, {"ok": True, **bank.get_htlc_preimage(ph)}
            if rel_path.startswith("/channel/revpub/"):
                tail = rel_path[len("/channel/revpub/") :]
                return 200, {"ok": True, **_dispatch_channel_revpub(bank, tail)}

            return 404, {
                "ok": False,
                "error": "NOT_FOUND",
                "error_code": "NOT_FOUND",
                "message": "Endpoint not found",
            }

        if m == "POST":
            method_name = _POST_ROUTE_METHODS.get(rel_path)
            if not method_name:
                return 404, {
                    "ok": False,
                    "error": "NOT_FOUND",
                    "error_code": "NOT_FOUND",
                    "message": "Endpoint not found",
                }
            if not write_b.check_and_record(bucket_ip, HTTP_WRITE_LIMIT_PER_MIN):
                raise ValueError("Too many requests — wait a moment and try again")

            max_bytes = MAX_TX_POST_BODY_BYTES if rel_path in _TX_POST_ROUTES else MAX_STD_POST_BODY_BYTES
            body_mv = memoryview(raw_body or b"")
            if len(body_mv) > max_bytes:
                return 413, {
                    "ok": False,
                    "error": "PAYLOAD_TOO_LARGE",
                    "error_code": "PAYLOAD_TOO_LARGE",
                    "message": f"Request body exceeded {max_bytes:,}-byte safety limit",
                }
            body_obj = parse_strict_json(body_mv)
            handler_fn = getattr(bank, method_name)
            res = handler_fn(body_obj)
            return 200, {"ok": True, **(res if isinstance(res, dict) else {"result": res})}

        return 405, {
            "ok": False,
            "error": "METHOD_NOT_ALLOWED",
            "error_code": "METHOD_NOT_ALLOWED",
            "message": f"HTTP method {sanitize_log_str(m, 16)} is not supported",
        }
    except (StaleBackupStateError, ValueError) as exc:
        code, err_code, msg = classify_api_error(exc)
        return code, {
            "ok": False,
            "error": msg,
            "error_code": err_code,
            "message": msg,
        }
    except Exception:
        return 500, {
            "ok": False,
            "error": "Internal Station error",
            "error_code": "INTERNAL_ERROR",
            "message": "Internal Station error",
        }


# === 3. BOUNDED-THREAD HTTP/1.1 KEEP-ALIVE SERVER & REQUEST HANDLER ===
class StationHTTPRequestHandler(http.server.BaseHTTPRequestHandler):
    """HTTP/1.1 Keep-Alive JSON handler with Expect: 100-continue body guards and zero stderr noise."""

    protocol_version = "HTTP/1.1"
    server_version = f"nah-station/{STATION_VERSION}"
    sys_version = ""
    timeout = KEEPALIVE_IDLE_TIMEOUT_SEC

    def setup(self):
        super().setup()
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

    def log_message(self, fmt, *args):
        _ = (fmt, args)

    def _max_post_bytes_for_current_path(self):
        parts = urllib.parse.urlsplit(str(self.path or "/"))
        rel_p = _normalize_api_rel_path(parts.path)
        return MAX_TX_POST_BODY_BYTES if rel_p in _TX_POST_ROUTES else MAX_STD_POST_BODY_BYTES

    def _write_json_response(self, status_code, payload_dict, head_only=False):
        cors = str(getattr(self.server.bank.cfg, "cors_allow_origin", "*") or "*")
        is_no_content = (int(status_code) == 204)
        body_b = b"" if is_no_content else json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")

        if getattr(self.server, "shutting_down", False):
            self.close_connection = True
        else:
            conn_hdr = str(self.headers.get("Connection") or "").strip().lower()
            if "close" in conn_hdr or self.request_version < "HTTP/1.1":
                self.close_connection = True

        self.send_response(int(status_code))
        if not is_no_content:
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body_b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Access-Control-Allow-Origin", cors)
        self.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept")
        self.send_header("Connection", "close" if self.close_connection else "keep-alive")
        self.end_headers()
        if not head_only and body_b:
            self.wfile.write(body_b)
        self.wfile.flush()

    def handle_expect_100(self):
        if self.command == "POST":
            if self.headers.get("Transfer-Encoding"):
                self.close_connection = True
                self._write_json_response(411, {
                    "ok": False,
                    "error": "Content-Length header is required",
                    "error_code": "LENGTH_REQUIRED",
                    "message": "Content-Length header is required",
                })
                return False
            raw_cl = str(self.headers.get("Content-Length") or "").strip()
            max_b = self._max_post_bytes_for_current_path()
            if raw_cl.isdigit() and int(raw_cl) > max_b:
                self.close_connection = True
                self._write_json_response(413, {
                    "ok": False,
                    "error": "PAYLOAD_TOO_LARGE",
                    "error_code": "PAYLOAD_TOO_LARGE",
                    "message": f"Request body exceeded {max_b:,}-byte safety limit",
                })
                return False
        self.send_response_only(100)
        self.end_headers()
        self.wfile.flush()
        return True

    def do_OPTIONS(self):
        self._write_json_response(204, {})

    def do_GET(self):
        peer_ip = self.client_address[0] if self.client_address else "127.0.0.1"
        code, payload = dispatch_station_http_request(
            self.server.bank, "GET", self.path, b"", self.headers, peer_ip=peer_ip
        )
        self._write_json_response(code, payload, head_only=False)

    def do_HEAD(self):
        peer_ip = self.client_address[0] if self.client_address else "127.0.0.1"
        code, payload = dispatch_station_http_request(
            self.server.bank, "HEAD", self.path, b"", self.headers, peer_ip=peer_ip
        )
        self._write_json_response(code, payload, head_only=True)

    def do_POST(self):
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            self._write_json_response(411, {
                "ok": False,
                "error": "Content-Length header is required",
                "error_code": "LENGTH_REQUIRED",
                "message": "Content-Length header is required",
            })
            return

        raw_cl = str(self.headers.get("Content-Length") or "0").strip()
        if not raw_cl.isdigit():
            self.close_connection = True
            self._write_json_response(400, {
                "ok": False,
                "error": "Invalid Content-Length header",
                "error_code": "BAD_REQUEST",
                "message": "Invalid Content-Length header",
            })
            return

        clen = int(raw_cl)
        max_b = self._max_post_bytes_for_current_path()
        if clen > max_b:
            self.close_connection = True
            self._write_json_response(413, {
                "ok": False,
                "error": "PAYLOAD_TOO_LARGE",
                "error_code": "PAYLOAD_TOO_LARGE",
                "message": f"Request body exceeded {max_b:,}-byte safety limit",
            })
            return

        buf = bytearray()
        while len(buf) < clen:
            chunk = self.rfile.read(min(65536, clen - len(buf)))
            if not chunk:
                self.close_connection = True
                return
            buf.extend(chunk)

        peer_ip = self.client_address[0] if self.client_address else "127.0.0.1"
        code, payload = dispatch_station_http_request(
            self.server.bank, "POST", self.path, buf, self.headers, peer_ip=peer_ip
        )
        self._write_json_response(code, payload, head_only=False)


class BoundedStationHTTPServer(http.server.HTTPServer):
    """Bounded-worker HTTP/1.1 keep-alive server with IPv4/IPv6 auto-detection and <0.2s shutdown."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = HTTP_LISTEN_BACKLOG

    def __init__(self, bank, host=None, port=None, max_workers=HTTP_WORKER_THREADS):
        self.bank = bank
        raw_h = str(bank.cfg.host if host is None else host).strip() or DEFAULT_HOST
        if raw_h.startswith("[") and raw_h.endswith("]"):
            raw_h = raw_h[1:-1]
        eff_p = int(bank.cfg.port if port is None else port)

        self.address_family = socket.AF_INET6 if ":" in raw_h else socket.AF_INET
        self.shutting_down = False
        w_cap = max(4, int(max_workers))
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=w_cap, thread_name_prefix="nah-http"
        )
        self._inflight_sem = threading.BoundedSemaphore(w_cap * 2)
        self._socks_lock = threading.Lock()
        self._active_socks = set()
        super().__init__((raw_h, eff_p), StationHTTPRequestHandler)

    def server_bind(self):
        if self.address_family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
            try:
                if self.server_address[0] in ("::", ""):
                    self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
        super().server_bind()

    def handle_error(self, request, client_address):
        _, exc, _ = sys.exc_info()
        if self.shutting_down or isinstance(exc, (OSError, EOFError)):
            return
        super().handle_error(request, client_address)

    def process_request(self, request, client_address):
        if self.shutting_down or not self._inflight_sem.acquire(blocking=False):
            self.close_request(request)
            return
        with self._socks_lock:
            self._active_socks.add(request)
        try:
            self._pool.submit(self._handle_pooled_request, request, client_address)
        except RuntimeError:
            with self._socks_lock:
                self._active_socks.discard(request)
            self._inflight_sem.release()
            self.close_request(request)

    def _handle_pooled_request(self, request, client_address):
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            with self._socks_lock:
                self._active_socks.discard(request)
            self.shutdown_request(request)
            self._inflight_sem.release()

    def _abort_idle_keepalive_sockets(self):
        with self._socks_lock:
            socks = list(self._active_socks)
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def shutdown(self):
        self.shutting_down = True
        self._abort_idle_keepalive_sockets()
        super().shutdown()

    def server_close(self):
        self.shutting_down = True
        self._abort_idle_keepalive_sockets()
        super().server_close()
        self._pool.shutdown(wait=True, cancel_futures=True)


# === 4. AUTONOMOUS SERVER RUNNER & EVERYDAY-ENGLISH OPERATOR CLI ===
def run_station_server(cfg):
    """Bootstraps (if first boot), starts the 4 autonomous worker loops, and serves HTTP/1.1 until SIGINT/SIGTERM."""
    boot_info = ensure_station_bootstrapped(cfg)
    if boot_info is not None:
        print("=" * 72, flush=True)
        print(f"nah Micro-Bank Station v{STATION_VERSION} — First-Boot Initialized", flush=True)
        print("=" * 72, flush=True)
        print(f"Vault Deposit Address : {boot_info['vault_address']}", flush=True)
        print(f"2-of-2 Account Key    : {boot_info['channel_station_address']}", flush=True)
        print(f"Configuration File    : {boot_info['env_path']}", flush=True)
        print(
            "IMPORTANT: Export an encrypted backup right away with:\n"
            f"  python3 {os.path.basename(__file__)} --backup ./station.nahbkp",
            flush=True,
        )
        print("=" * 72, flush=True)

    shutdown_event = threading.Event()
    with open_station_stack(cfg, sync_startup=True, fail_on_sync_error=False) as (bank, _guard, worker):
        httpd = BoundedStationHTTPServer(bank)
        bind_str = format_http_host_port(httpd.server_address[0], httpd.server_address[1])
        worker_threads = start_background_workers(worker, shutdown_event)

        prev_int = signal.getsignal(signal.SIGINT)
        prev_term = signal.getsignal(signal.SIGTERM)

        def _on_signal(_signum, _frame):
            if not shutdown_event.is_set():
                shutdown_event.set()
                threading.Thread(target=httpd.shutdown, daemon=True).start()

        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGINT, _on_signal)
            signal.signal(signal.SIGTERM, _on_signal)

        print(
            f"[READY] nah Micro-Bank Station v{STATION_VERSION} listening on http://{bind_str}{API_PREFIX} "
            f"| Vault: {bank.vault_address}",
            flush=True,
        )
        try:
            httpd.serve_forever(poll_interval=0.25)
        except KeyboardInterrupt:
            shutdown_event.set()
        finally:
            shutdown_event.set()
            if threading.current_thread() is threading.main_thread():
                signal.signal(signal.SIGINT, prev_int)
                signal.signal(signal.SIGTERM, prev_term)
            httpd.server_close()
            for wt in worker_threads:
                wt.join(timeout=2.0)


def _format_beacon_status_line(st, cfg):
    ann_u = str(st.get("announced_beacon_url") or "").strip()
    pub_u = str(st.get("public_url") or cfg.public_url or "").strip()
    if ann_u:
        return f"ANNOUNCED ({ann_u})"
    if pub_u:
        if bool(cfg.auto_announce_beacon):
            return f"PENDING AUTO-ANNOUNCE ({pub_u})"
        return f"NOT ANNOUNCED ({pub_u} — set AUTO_ANNOUNCE_BEACON=true or run --announce-beacon)"
    return "PRIVATE MODE (no public HTTPS URL configured)"


def _print_status_human(st, cfg):
    st_code = str(st.get("status") or "UNKNOWN")
    ok = bool(st.get("ok", False))
    if st_code == "HEALTHY" and ok:
        status_banner = "HEALTHY (READY)"
    elif st_code == "WARMING_UP" and ok:
        status_banner = "WARMING_UP (READY — CONFIRMING ON BITCOIN)"
    elif st_code == "LOW_FEE_SATS" and ok:
        status_banner = "LOW_FEE_SATS (FEE RESERVE TOP-UP NEEDED)"
    elif st_code == "LOW_FREE_NAH" and ok:
        status_banner = "LOW_FREE_NAH (NAH LIQUIDITY TOP-UP NEEDED)"
    elif st_code == "RESTORE_HOLD" and ok:
        status_banner = "RESTORE_HOLD (READY — 24H COLD-SWEEP PAUSE)"
    else:
        status_banner = f"{st_code} ({'READY' if ok else 'ACTION NEEDED'})"

    srv_lbl = "RUNNING" if st.get("server_running") else "STOPPED"
    cold_raw = str(st.get("cold_address") or "")
    cold_lbl = cold_raw if (cold_raw and cold_raw != DEFAULT_COLD_ADDRESS) else "NOT CONFIGURED"
    pub_lbl = str(st.get("public_url") or "") or "PRIVATE (local / self-hosted)"

    u_sats = int(st.get("usable_sats", 0))
    mem_sats = int(st.get("trusted_mempool_sats", 0))
    acc_sats = int(st.get("accreted_carrier_sats", 0))
    mem_tail = f" (+ {mem_sats:,} confirming)" if mem_sats > 0 else ""

    print("=" * 72)
    print(f"nah Micro-Bank Station v{st.get('station_version', STATION_VERSION)} — Status Report")
    print("=" * 72)
    print(f"Overall Health        : {status_banner}")
    print(f"Status Note           : {st.get('status_note', '')}")
    print(f"Background Server     : {srv_lbl}")
    print(f"Vault Address         : {st.get('vault_address') or '(not initialized)'}")
    print(f"2-of-2 Account Key    : {st.get('channel_station_address') or '(not initialized)'}")
    print(f"Cold Savings Wallet   : {cold_lbl}")
    print(f"Public HTTPS URL      : {pub_lbl}")
    print(f"Directory Beacon      : {_format_beacon_status_line(st, cfg)}")
    print("-" * 72)
    print(
        f"1-for-1 Vault Backing : {int(st.get('vault_nahs', 0)):,} nah in Vault "
        f"/ {int(st.get('pocket_liabilities_nahs', 0)):,} nah in user Pockets "
        f"({int(st.get('free_unallocated_nahs', 0)):,} free nah)"
    )
    print(
        f"Vault Parallel Coins  : {int(st.get('confirmed_vault_packets', 0))} nah packets "
        f"| {int(st.get('confirmed_sat_utxos', 0))} plain-BTC fee coins"
    )
    print(
        f"Plain-BTC Fee Reserve : {u_sats:,} confirmed sats{mem_tail} "
        f"| +{acc_sats:,} accreted carrier sats"
    )
    print(
        f"Active Accounts       : {int(st.get('active_pockets', 0)):,} Pockets "
        f"| {int(st.get('active_channels', 0)):,} 2-of-2 accounts "
        f"| {int(st.get('verified_peer_stations', 0)):,} peer Stations"
    )
    print(
        f"Harvest & Cold Sweeps : +{int(st.get('lifetime_earned_fee_nah', 0)):,} nah & "
        f"+{int(st.get('lifetime_earned_fee_sats', 0)):,} sats earned "
        f"| {int(st.get('total_cold_swept_nahs', 0)):,} nah & "
        f"{int(st.get('total_cold_swept_sats', 0)):,} sats swept to Cold"
    )
    net = st.get("network") or {}
    if net.get("probed"):
        if net.get("synced"):
            print(
                f"Timechain Sync        : SYNCED (Bitcoin block {int(net.get('btc_tip_height', 0)):,} "
                f"/ nah block {int(net.get('nah_tip_height', 0)):,})"
            )
        else:
            err_s = net.get("error") or (
                f"Bitcoin={net.get('btc_tip_height', 0)} vs nah={net.get('nah_tip_height', 0)}"
            )
            print(f"Timechain Sync        : SYNCING ({err_s})")

    for w in (st.get("warnings") or ()):
        if w != st.get("status_note"):
            print(f"[NOTE] {w}")
    for e in (st.get("errors") or ()):
        if e != st.get("status_note"):
            print(f"[ALERT] {e}")
    print("=" * 72)


def _read_backup_passphrase(args, confirm=False):
    raw_pw = str(
        getattr(args, "passphrase", "") or os.environ.get("NAH_BACKUP_PASSPHRASE") or ""
    )
    if raw_pw:
        if len(raw_pw) < MIN_PASSPHRASE_CHARS:
            raise ValueError(f"Backup passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")
        return raw_pw
    if not sys.stdin.isatty():
        raise ValueError(
            "Pass --passphrase or set NAH_BACKUP_PASSPHRASE when running non-interactively"
        )
    pw1 = getpass.getpass(f"Enter backup passphrase (at least {MIN_PASSPHRASE_CHARS} characters): ")
    if len(pw1) < MIN_PASSPHRASE_CHARS:
        raise ValueError(f"Backup passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")
    if confirm:
        pw2 = getpass.getpass("Confirm backup passphrase: ")
        if pw1 != pw2:
            raise ValueError("Passphrases did not match")
    return pw1


def _run_interactive_or_flag_setup(args, env_path):
    abs_env = os.path.abspath(os.path.expanduser(env_path))
    opts = {"env_path": abs_env}
    has_cli_opts = any(
        getattr(args, attr, None) is not None
        for attr in ("cold_address", "public_url", "proxy_mode", "explorer_api")
    )
    if has_cli_opts or not sys.stdin.isatty():
        for attr in ("cold_address", "public_url", "proxy_mode", "explorer_api"):
            val = getattr(args, attr, None)
            if val is not None:
                opts[attr] = val
    else:
        existing = parse_env_file(abs_env) if os.path.exists(abs_env) else {}
        cur_cold = existing.get("STATION_COLD_ADDRESS", "")
        cur_pub = existing.get("STATION_PUBLIC_URL", "")
        cur_pm = existing.get("STATION_PROXY_MODE", "cloudflare" if cur_pub else "direct")
        cur_exp = existing.get("EXPLORER_API", DEFAULT_EXPLORER_API)

        print(f"--- nah Micro-Bank Station v{STATION_VERSION} — 3-Step Setup ---")
        ans_cold = input(
            f"1. Cold Savings Wallet bc1p address for automatic profit sweeps [{cur_cold or 'skip for now'}]: "
        ).strip()
        if ans_cold:
            opts["cold_address"] = ans_cold

        ans_pub = input(
            f"2. Public HTTPS URL (or Enter for private local mode) [{cur_pub or 'private'}]: "
        ).strip()
        if ans_pub:
            opts["public_url"] = ans_pub
            eff_pub = "" if ans_pub.lower() in ("private", "local", "none", "off") else ans_pub
        else:
            eff_pub = cur_pub

        if eff_pub:
            ans_pm = input(
                f"   HTTPS connection mode (cloudflare / caddy / direct) [{cur_pm or 'cloudflare'}]: "
            ).strip().lower()
            opts["proxy_mode"] = ans_pm or cur_pm or "cloudflare"

        ans_exp = input(
            f"3. Explorer URL (or 'none' for local Bitcoin Core + nah-core node) [{cur_exp}]: "
        ).strip()
        if ans_exp:
            opts["explorer_api"] = ans_exp

    env_dir = os.path.dirname(abs_env) or "."
    os.makedirs(env_dir, mode=0o700, exist_ok=True)
    return setup_station_data(opts)


def build_cli_parser():
    p = argparse.ArgumentParser(
        prog="nah_back_station.py",
        description=f"nah Micro-Bank Station v{STATION_VERSION} — Hands-Off Self-Custody Payment & Harvest Server",
    )
    p.add_argument("--env", default="", help="Path to nah_station.env configuration file")
    p.add_argument("--setup", action="store_true", help="Configure Cold Savings Wallet, public HTTPS URL & explorer")
    p.add_argument("--status", action="store_true", help="Show live Station health, 1-for-1 Vault backing & harvest totals")
    p.add_argument("--backup", metavar="FILE", default="", help="Export an online-safe encrypted Station backup file (.nahbkp)")
    p.add_argument("--restore", metavar="FILE", default="", help="Restore an encrypted Station backup file (.nahbkp) while server is stopped")
    p.add_argument("--withdraw-all", action="store_true", help="Sweep unallocated Vault nah & BTC sats to Cold Savings Wallet")
    p.add_argument("--announce-beacon", action="store_true", help="Publish Station public HTTPS URL to the Bitcoin directory")
    p.add_argument("--verify-backing", metavar="BC1P_ADDRESS", default="", help="Verify 1-for-1 Bitcoin Vault backing proof for a wallet")
    p.add_argument("--station-url", default="", help="Remote Station HTTPS URL for --verify-backing")
    p.add_argument("--cold-address", default=None, help="Cold Savings Wallet bc1p address (for --setup)")
    p.add_argument("--public-url", default=None, help="Public Station HTTPS URL or 'private' (for --setup)")
    p.add_argument("--proxy-mode", default=None, help="HTTPS connection mode: cloudflare, caddy, or direct (for --setup)")
    p.add_argument("--explorer-api", default=None, help="Explorer URL or 'none' for local node mode (for --setup)")
    p.add_argument("--passphrase", default="", help="Backup passphrase (12+ chars; or prompt interactively)")
    p.add_argument("--feerate", type=float, default=None, help="Optional Bitcoin network fee rate override in sats/vByte")
    p.add_argument("--keep-sats", type=int, default=None, help="Optional BTC sats to leave in Vault during --withdraw-all")
    p.add_argument("--offline", action="store_true", help="Skip live Bitcoin timechain queries during --status or --verify-backing")
    p.add_argument("--force", action="store_true", help="Allow --restore to overwrite existing files (or ignore 7-day unclaimed holds on --withdraw-all)")
    p.add_argument("--json", action="store_true", help="Print machine-readable JSON output")
    return p


def main(argv=None):
    parser = build_cli_parser()
    args = parser.parse_args(argv)
    env_path = ""

    try:
        env_path = _resolve_default_env_path(args.env)

        if args.setup:
            res = _run_interactive_or_flag_setup(args, env_path)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print("=" * 72)
                print(f"Setup saved to        : {res['env_path']}")
                print(f"Vault Deposit Address : {res['vault_address']}")
                print(f"2-of-2 Account Key    : {res['channel_station_address']}")
                print(f"Cold Savings Wallet   : {res['cold_address'] or 'NOT SET (can add anytime)'}")
                print(f"Public HTTPS URL      : {res['public_url'] or 'PRIVATE (local mode)'}")
                print("=" * 72)
                print(
                    "Next steps:\n"
                    "  1. Export an encrypted backup: python3 nah_back_station.py --backup ./station.nahbkp\n"
                    "  2. Send 75,000–100,000 plain BTC sats + working nah liquidity to your Vault Deposit Address.\n"
                    "  3. Start your Station:         python3 nah_back_station.py"
                )
            return 0

        cfg = StationConfig(env_path=env_path)

        if args.status:
            st = collect_station_status(cfg, probe_network=(not bool(args.offline)))
            if args.json:
                print(json.dumps(st, indent=2))
            else:
                _print_status_human(st, cfg)
            return 0 if st.get("ok", False) else 1

        if args.backup:
            bkp_out = os.path.abspath(os.path.expanduser(args.backup))
            pw = _read_backup_passphrase(args, confirm=True)
            res = export_sealed_station_backup(cfg.key_path, cfg.db_path, bkp_out, pw)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"[OK] Encrypted Station backup saved to {res['backup_path']} "
                    f"({int(res['sealed_bytes']):,} bytes) for Vault {res['vault_address']}"
                )
            return 0

        if args.restore:
            bkp_in = os.path.abspath(os.path.expanduser(args.restore))
            pw = _read_backup_passphrase(args, confirm=False)
            res = import_unsealed_station_backup(
                bkp_in, cfg.key_path, cfg.db_path, pw,
                overwrite=bool(args.force), cfg=cfg,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"[OK] Restored Vault {res['vault_address']} into {res['db_path']}.\n"
                    f"Post-restore 24-hour Cold-sweep safety pause and replay protection are armed."
                )
            return 0

        if args.verify_backing:
            res = verify_account_por_cli(
                cfg, args.verify_backing,
                station_url=args.station_url,
                verify_onchain=(not bool(args.offline)),
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                verdict = "VERIFIED" if res["verified"] else "FAILED"
                print(f"[{verdict}] {res['note']}")
                print(f"  Wallet Address : {res['address']}")
                print(f"  Vault Address  : {res['vault_address']}")
                print(f"  Balance Proof  : {res['por_root_hex']}")
            return 0 if res["verified"] else 1

        if args.announce_beacon:
            if not cfg.public_url:
                raise ValueError(
                    "Set STATION_PUBLIC_URL in nah_station.env before publishing a Bitcoin directory announcement"
                )
            norm_u = normalize_peer_station_url(
                cfg.public_url, allow_loopback_http=bool(cfg.allow_loopback_peers)
            )
            if is_station_db_locked(cfg.db_path):
                if os.path.exists(cfg.db_path):
                    ro_db = StationDB(cfg.db_path, read_only=True, cfg=cfg)
                    try:
                        with ro_db.read_cursor() as rcur:
                            ann_u = ro_db.get_announced_beacon_url_ro(rcur)
                            prev_vtx = rcur.execute(
                                "SELECT txid, fee_sats FROM vault_txs "
                                "WHERE tx_kind = 'BEACON_ANNOUNCE' AND status != 'REVERTED' "
                                "ORDER BY created_at DESC LIMIT 1"
                            ).fetchone()
                    finally:
                        ro_db.close()
                    if ann_u == norm_u:
                        res = {
                            "public_url": norm_u,
                            "l1_beacon_address": BEACON_ADDRESS,
                            "already_announced": True,
                            "txid": (str(prev_vtx["txid"]) if prev_vtx else ""),
                            "raw_tx_hex": "",
                            "vsize": 0,
                            "fee_sats": (int(prev_vtx["fee_sats"]) if prev_vtx else 0),
                        }
                        if args.json:
                            print(json.dumps(res, indent=2))
                        else:
                            print(f"[OK] Public URL {res['public_url']} is already announced on Bitcoin ({res['l1_beacon_address']}).")
                        return 0
                raise ValueError(
                    "Station server is currently running — set AUTO_ANNOUNCE_BEACON=true in nah_station.env "
                    "and restart nah-station, or stop nah-station briefly before running --announce-beacon"
                )

            with open_station_stack(cfg, sync_startup=True, fail_on_sync_error=True) as (bank, _g, _w):
                res = bank.announce_l1_beacon(feerate_sat_vb=args.feerate)
            if args.json:
                print(json.dumps(res, indent=2))
            elif res.get("already_announced"):
                print(f"[OK] Public URL {res['public_url']} is already announced on Bitcoin ({res['l1_beacon_address']}).")
            else:
                print(
                    f"[OK] Directory beacon broadcasted for {res['public_url']}!\n"
                    f"  Transaction ID : {res['txid']} (fee: {int(res['fee_sats'])} sats)"
                )
            return 0

        if args.withdraw_all:
            if is_station_db_locked(cfg.db_path):
                raise ValueError(
                    "Stop the running Station server before sweeping funds with --withdraw-all "
                    "(e.g. sudo systemctl stop nah-station)"
                )
            with open_station_stack(cfg, sync_startup=True, fail_on_sync_error=True) as (bank, _g, _w):
                res = bank.withdraw_all_to_cold(
                    feerate_sat_vb=args.feerate,
                    keep_emergency_sats=args.keep_sats,
                    ignore_unclaimed_holds=bool(args.force),
                )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"[{res['status']}] Swept {int(res['swept_nah']):,} nah & {int(res['swept_sats']):,} sats "
                    f"to Cold Wallet {res['cold_address']} across {int(res['batch_count'])} tx(s) "
                    f"(protected user Pockets: {int(res['protected_por_liabilities_nah']):,} nah)."
                )
                for tx_id in (res.get("txids") or ()):
                    print(f"  txid: {tx_id}")
            return 0

        run_station_server(cfg)
        return 0
    except KeyboardInterrupt:
        return 0
    except PermissionError as exc:
        bad_p = getattr(exc, "filename", "") or env_path
        err_msg = (
            f"Permission denied accessing {sanitize_log_str(bad_p, 120)} — "
            "if your Station runs as the 'nahop' service user, prefix your command with: "
            "sudo -H -u nahop python3 /opt/nah-core/nah_back_station.py ..."
        )
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": err_msg}))
        else:
            print(f"[ERROR] {err_msg}", file=sys.stderr)
        return 1
    except Exception as exc:
        err_msg = sanitize_log_str(exc, 240)
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": err_msg}))
        else:
            print(f"[ERROR] {err_msg}", file=sys.stderr)
        return 1


__all__ = [
    "BoundedStationHTTPServer", "HTTP_LISTEN_BACKLOG",
    "HTTP_READ_LIMIT_PER_MIN", "HTTP_WORKER_THREADS",
    "HTTP_WRITE_LIMIT_PER_MIN", "KEEPALIVE_IDLE_TIMEOUT_SEC",
    "MAX_REQUEST_URL_CHARS", "MAX_STD_POST_BODY_BYTES",
    "MAX_TX_POST_BODY_BYTES", "StationHTTPRequestHandler", "build_cli_parser",
    "classify_api_error", "dispatch_station_http_request", "main",
    "open_station_stack", "run_station_server", "verify_account_por_cli",
]


if __name__ == "__main__":
    sys.exit(main())
