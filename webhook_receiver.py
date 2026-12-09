from collections import defaultdict, deque
from datetime import datetime, timezone
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import threading
import time
import config

MAX_PAYLOAD_BYTES = 262_144  # 256 KB strict cap
RATE_LIMIT_MAX = 120         # requests per minute per client IP
RATE_LIMIT_WINDOW = 60.0

_ingest_lock = threading.Lock()
_rate_lock = threading.Lock()
_rate_buckets: dict[str, deque[float]] = defaultdict(deque)


def is_non_localhost_host(host: str | None = None) -> bool:
    """Security Control #4: Return True if `WEBHOOK_HOST` is bound to a non-loopback interface."""
    target = (config.WEBHOOK_HOST if host is None else host).strip().lower()
    return target not in ("127.0.0.1", "localhost", "::1")


def _update_env_token(new_token: str, env_path: str | None = None) -> None:
    """Persist `WEBHOOK_SECRET_TOKEN` to `.env` without disturbing other keys."""
    target = env_path or os.path.join(config.BASE_DIR, ".env")
    lines: list[str] = []
    if os.path.exists(target):
        with open(target, "r", encoding="utf-8", errors="ignore") as fh:
            lines = fh.read().splitlines()

    updated = False
    out_lines: list[str] = []
    for line in lines:
        if line.startswith("WEBHOOK_SECRET_TOKEN="):
            out_lines.append(f"WEBHOOK_SECRET_TOKEN={new_token}")
            updated = True
        else:
            out_lines.append(line)

    if not updated:
        out_lines.append(f"WEBHOOK_SECRET_TOKEN={new_token}")

    with open(target, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out_lines) + "\n")


def ensure_webhook_token(env_path: str | None = None) -> str:
    """Return configured `WEBHOOK_SECRET_TOKEN`, or auto-generate and save a 32-char hex token."""
    token = getattr(config, "WEBHOOK_SECRET_TOKEN", "").strip()
    if token:
        return token
    new_token = secrets.token_hex(16)
    config.WEBHOOK_SECRET_TOKEN = new_token
    os.environ["WEBHOOK_SECRET_TOKEN"] = new_token
    _update_env_token(new_token, env_path=env_path)
    return new_token


def rotate_webhook_token(env_path: str | None = None) -> str:
    """Generate a new 32-char hex webhook token and persist it to `.env`."""
    new_token = secrets.token_hex(16)
    config.WEBHOOK_SECRET_TOKEN = new_token
    os.environ["WEBHOOK_SECRET_TOKEN"] = new_token
    _update_env_token(new_token, env_path=env_path)
    return new_token


def _check_rate_limit(client_ip: str, now: float | None = None) -> bool:
    """Return True if `client_ip` is within 120 req/min, False if rate-limited."""
    ts = time.monotonic() if now is None else now
    cutoff = ts - RATE_LIMIT_WINDOW
    with _rate_lock:
        dq = _rate_buckets[client_ip]
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= RATE_LIMIT_MAX:
            return False
        dq.append(ts)
        return True


def normalize_webhook_payload(payload: dict) -> dict:
    """Normalize Splunk, Elastic, Wazuh, or generic JSON into a flat triage-ready dict."""
    record = dict(payload) if isinstance(payload, dict) else {"raw_payload": str(payload)}
    if isinstance(record.get("result"), dict):
        record.setdefault("_ingest_source", "webhook:splunk")
    elif "rule" in record or "syscheck" in record:
        record.setdefault("_ingest_source", "webhook:wazuh")
    else:
        record.setdefault("_ingest_source", "webhook:generic")
    record["_received_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return record


def _append_ingest_record(record: dict, ingest_file: str | None = None) -> None:
    """Append a single-line NDJSON record to `WEBHOOK_INGEST_FILE` thread-safely."""
    target = ingest_file or config.WEBHOOK_INGEST_FILE
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    line = json.dumps(record, separators=(",", ":")) + "\n"
    with _ingest_lock:
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(line)


class WebhookRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler enforcing token auth, 256 KB cap, rate-limiting, and NDJSON ingest."""

    server_version = "AegisTriageWebhook/1.1"

    def log_message(self, format: str, *args) -> None:
        return

    def _send_json(self, status_code: int, body: dict) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json(200, {"status": "ok"})
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        client_ip = self.client_address[0] if self.client_address else "unknown"
        if not _check_rate_limit(client_ip):
            print(f"[SECURITY][WEBHOOK] Rate limit exceeded (429) for {client_ip}")
            self._send_json(429, {"error": "Too Many Requests"})
            return

        path = self.path.split("?", 1)[0].rstrip("/")
        expected_token = ensure_webhook_token()

        provided_token: str | None = None
        if path == "/webhook":
            provided_token = self.headers.get("X-Aegis-Token", "").strip()
        elif path.startswith("/webhook/"):
            provided_token = path[len("/webhook/"):].strip()
        else:
            self._send_json(404, {"error": "Not found"})
            return

        if not provided_token or not hmac.compare_digest(provided_token, expected_token):
            print(f"[SECURITY][WEBHOOK] Rejected unauthorized POST from {client_ip} ({path})")
            self._send_json(401, {"error": "Unauthorized"})
            return

        content_length_raw = self.headers.get("Content-Length")
        if content_length_raw is None:
            self._send_json(411, {"error": "Content-Length header required"})
            return
        try:
            content_length = int(content_length_raw)
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return

        if content_length < 0:
            self._send_json(400, {"error": "Invalid Content-Length"})
            return
        if content_length > MAX_PAYLOAD_BYTES:
            print(f"[SECURITY][WEBHOOK] Rejected oversized payload ({content_length} bytes) from {client_ip}")
            self._send_json(413, {"error": "Payload Too Large (max 256 KB)"})
            return

        body_bytes = self.rfile.read(content_length)
        if len(body_bytes) > MAX_PAYLOAD_BYTES:
            self._send_json(413, {"error": "Payload Too Large (max 256 KB)"})
            return

        try:
            payload = json.loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "Invalid JSON payload"})
            return

        if not isinstance(payload, dict):
            self._send_json(400, {"error": "JSON body must be an object"})
            return

        ingest_file = getattr(self.server, "ingest_file", None)
        record = normalize_webhook_payload(payload)
        _append_ingest_record(record, ingest_file=ingest_file)
        self._send_json(200, {"status": "accepted", "source": record["_ingest_source"]})


class AegisWebhookServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address, RequestHandlerClass, ingest_file: str | None = None):
        self.ingest_file = ingest_file
        super().__init__(server_address, RequestHandlerClass)


def start_webhook_server(
    host: str | None = None,
    port: int | None = None,
    ingest_file: str | None = None,
    daemon: bool = True,
) -> AegisWebhookServer | None:
    """Start the background `ThreadingHTTPServer` webhook listener."""
    bind_host = config.WEBHOOK_HOST if host is None else host
    bind_port = config.WEBHOOK_PORT if port is None else port
    ensure_webhook_token()
    try:
        server = AegisWebhookServer((bind_host, bind_port), WebhookRequestHandler, ingest_file=ingest_file)
    except OSError as e:
        print(f"[WARNING][WEBHOOK] Could not bind {bind_host}:{bind_port}: {e}")
        return None

    thread = threading.Thread(target=server.serve_forever, name="AegisWebhookServer", daemon=daemon)
    thread.start()
    print(f"[WEBHOOK] Listening on http://{bind_host}:{bind_port}/webhook (localhost_only={not is_non_localhost_host(bind_host)})")
    return server
