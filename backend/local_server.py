"""Local HTTP backend server for ClipSecure (Phase 1).

Uses only the Python standard library and runs on http://localhost:8787.
"""

from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import socket
import threading
import time
from urllib.parse import unquote, urlsplit
import uuid

HOST = "localhost"
PORT = 8787
SCHEMA_VERSION = "1.0.0"
MAX_TEXT_CHARS = 8000
MAX_PREVIEW_CHARS = 200
MAX_BODY_BYTES = 1024 * 1024

RATE_LIMIT_MAX_REQUESTS = 60
RATE_LIMIT_WINDOW_SECONDS = 60

ALLOWED_USER_ACTIONS = {"delete", "ignore", "report", "none"}

_reports_lock = threading.Lock()
_reports_store: dict[str, dict] = {}

_rate_limit_lock = threading.Lock()
_request_timestamps: dict[str, list[float]] = {}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extract_domain(page_url: str) -> str:
    if not page_url:
        return ""
    try:
        return urlsplit(page_url).hostname or ""
    except ValueError:
        return ""


def _build_text_preview(text: str) -> str:
    collapsed = re.sub(r"\s+", " ", text.strip())
    if len(collapsed) <= MAX_PREVIEW_CHARS:
        return collapsed
    return collapsed[: MAX_PREVIEW_CHARS - 3] + "..."


def _derive_verdict(score: int) -> str:
    if score >= 60:
        return "malicious"
    if score >= 25:
        return "suspicious"
    return "safe"


def _derive_detail_level(score: int) -> str:
    return "full" if score >= 60 else "basic"


def _is_rate_limited(client_ip: str) -> bool:
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    with _rate_limit_lock:
        timestamps = [ts for ts in _request_timestamps.get(client_ip, []) if ts > cutoff]
        if len(timestamps) >= RATE_LIMIT_MAX_REQUESTS:
            _request_timestamps[client_ip] = timestamps
            return True
        timestamps.append(now)
        _request_timestamps[client_ip] = timestamps
        return False


def _temporary_scoring_stub(text: str, payload: dict) -> dict:
    """TEMPORARY SCORING STUB for POST /v1/check (Phase 1).

    This placeholder will be replaced by backend/scoring.py in Phase 2.
    """
    normalized = re.sub(r"\s+", " ", text.strip()).lower()

    high_risk_tokens = (
        "powershell",
        "pwsh",
        "mshta",
        "certutil",
        "msiexec",
        "invoke-expression",
        "osascript",
        "frombase64string",
    )
    medium_risk_tokens = (
        "curl ",
        "wget ",
        "iwr ",
        "irm ",
        "iex",
        "bash",
        "cmd /c",
    )

    if any(token in normalized for token in high_risk_tokens):
        score = 70
        verdict = "malicious"
        reason = "Temporary backend stub flagged high-risk command keywords."
        explanation = (
            "Temporary Phase 1 scoring stub detected high-risk shell or Windows "
            "execution keywords. Full rule scoring will be enabled in Phase 2."
        )
    elif any(token in normalized for token in medium_risk_tokens):
        score = 35
        verdict = "suspicious"
        reason = "Temporary backend stub flagged potentially risky shell keywords."
        explanation = (
            "Temporary Phase 1 scoring stub detected shell-related keywords. "
            "Full rule scoring will be enabled in Phase 2."
        )
    else:
        score = 0
        verdict = "safe"
        reason = "No suspicious patterns found by temporary backend stub."
        explanation = "Temporary Phase 1 scoring stub found no high-risk keywords."

    matched_rules = payload.get("matched_rules")
    if not isinstance(matched_rules, list):
        matched_rules = []

    return {
        "verdict": verdict,
        "score": score,
        "matched_rules": matched_rules,
        "reason": reason,
        "explanation": explanation,
    }


def _extract_nonempty_text(payload: dict, allow_text_full: bool = False) -> tuple[str, bool]:
    raw = payload.get("text")
    if raw is None and allow_text_full:
        raw = payload.get("text_full")
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Missing or empty 'text' field.")

    truncated = bool(payload.get("truncated")) or len(raw) > MAX_TEXT_CHARS
    capped_text = raw[:MAX_TEXT_CHARS]
    return capped_text, truncated


class ClipSecureHandler(BaseHTTPRequestHandler):
    """HTTP request handler for ClipSecure local backend endpoints."""

    server_version = "ClipSecureLocal/1.0"

    def address_string(self) -> str:
        return self.client_address[0] if self.client_address else "-"

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")

    def _send_json(self, status_code: int, body: dict) -> None:
        encoded = json.dumps(body).encode("utf-8")
        self.send_response(status_code)
        self._send_cors_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def _send_error_json(self, status_code: int, message: str) -> None:
        self._send_json(status_code, {"error": message})

    def _read_json_body(self) -> dict:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            raise ValueError("Invalid JSON: missing Content-Length header.")
        try:
            content_length = int(raw_length)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header.") from exc

        if content_length <= 0:
            raise ValueError("Invalid JSON: empty request body.")
        if content_length > MAX_BODY_BYTES:
            raise ValueError("Request body exceeds maximum allowed size.")

        raw_bytes = self.rfile.read(content_length)
        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Invalid UTF-8 in request body.") from exc

        try:
            data = json.loads(decoded)
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid JSON body.") from exc

        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def _check_rate_limit(self) -> bool:
        client_ip = self.client_address[0] if self.client_address else "unknown"
        if _is_rate_limited(client_ip):
            self._send_error_json(429, "Rate limit exceeded.")
            return False
        return True

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._send_cors_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        try:
            if not self._check_rate_limit():
                return

            path = urlsplit(self.path).path
            if path.startswith("/v1/report/"):
                event_id = unquote(path[len("/v1/report/") :]).strip("/")
                if not event_id or "/" in event_id:
                    self._send_error_json(404, "Event not found.")
                    return

                with _reports_lock:
                    stored = _reports_store.get(event_id)

                if stored is None:
                    self._send_error_json(404, f"Unknown event ID: {event_id}")
                    return

                self._send_json(200, stored)
                return

            self._send_error_json(404, "Endpoint not found.")
        except Exception:
            self._send_error_json(500, "Internal server error.")

    def do_POST(self) -> None:
        try:
            if not self._check_rate_limit():
                return

            path = urlsplit(self.path).path
            if path not in ("/v1/check", "/v1/report"):
                self._send_error_json(404, "Endpoint not found.")
                return

            try:
                payload = self._read_json_body()
            except ValueError as exc:
                self._send_error_json(400, str(exc))
                return

            if path == "/v1/check":
                self._handle_check(payload)
                return

            if path == "/v1/report":
                self._handle_report(payload)
                return
        except Exception:
            self._send_error_json(500, "Internal server error.")

    def _handle_check(self, payload: dict) -> None:
        try:
            text_full, _ = _extract_nonempty_text(payload, allow_text_full=False)
        except ValueError as exc:
            self._send_error_json(400, str(exc))
            return

        result = _temporary_scoring_stub(text_full, payload)
        response = {
            "verdict": result["verdict"],
            "score": result["score"],
            "matched_rules": result["matched_rules"],
            "reason": result["reason"],
            "explanation": result["explanation"],
            "checked_offline": False,
            "ip_addresses": [],
        }
        self._send_json(200, response)

    def _handle_report(self, payload: dict) -> None:
        try:
            text_full, truncated = _extract_nonempty_text(payload, allow_text_full=True)
        except ValueError as exc:
            self._send_error_json(400, str(exc))
            return

        raw_user_action = payload.get("user_action", "report")
        if not isinstance(raw_user_action, str) or raw_user_action not in ALLOWED_USER_ACTIONS:
            self._send_error_json(
                400,
                "Invalid 'user_action'. Must be one of: delete, ignore, report, none.",
            )
            return

        raw_score = payload.get("score", 0)
        if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
            self._send_error_json(400, "Invalid 'score'. Must be a number.")
            return
        score = max(0, min(100, int(raw_score)))

        verdict = payload.get("verdict")
        if verdict not in ("safe", "suspicious", "malicious"):
            verdict = _derive_verdict(score)

        matched_rules = payload.get("matched_rules")
        if not isinstance(matched_rules, list):
            matched_rules = []

        raw_event_id = payload.get("event_id")
        if isinstance(raw_event_id, str) and raw_event_id.strip():
            event_id = raw_event_id.strip()
        else:
            event_id = f"evt_{uuid.uuid4().hex[:12]}"

        page_url = payload.get("page_url")
        page_url_str = page_url if isinstance(page_url, str) else ""

        domain = payload.get("domain")
        domain_str = domain if isinstance(domain, str) and domain else _extract_domain(page_url_str)

        page_title = payload.get("page_title")
        page_title_str = page_title if isinstance(page_title, str) else ""

        write_method = payload.get("write_method")
        write_method_str = write_method if isinstance(write_method, str) and write_method else "unknown"

        created_at = payload.get("created_at") or payload.get("timestamp")
        created_at_str = created_at if isinstance(created_at, str) and created_at else _utc_now_iso()

        reason = payload.get("reason")
        reason_str = reason if isinstance(reason, str) else ""

        explanation = payload.get("explanation")
        explanation_str = explanation if isinstance(explanation, str) else ""

        extension_version = payload.get("extension_version")
        extension_version_str = (
            extension_version if isinstance(extension_version, str) and extension_version else "1.0.0"
        )

        user_agent = payload.get("user_agent")
        user_agent_str = user_agent if isinstance(user_agent, str) else ""

        stored_event = {
            "event_id": event_id,
            "created_at": created_at_str,
            "page_url": page_url_str,
            "domain": domain_str,
            "page_title": page_title_str,
            "write_method": write_method_str,
            "text_preview": _build_text_preview(text_full),
            "text_full": text_full,
            "truncated": truncated,
            "verdict": verdict,
            "score": score,
            "matched_rules": matched_rules,
            "reason": reason_str,
            "explanation": explanation_str,
            "checked_offline": bool(payload.get("checked_offline", False)),
            "ip_addresses": None,
            "reverse_dns": None,
            "registration_info": None,
            "detail_level": _derive_detail_level(score),
            "user_action": raw_user_action,
            "extension_version": extension_version_str,
            "user_agent": user_agent_str,
            "schema_version": SCHEMA_VERSION,
            "stored_at": _utc_now_iso(),
        }

        with _reports_lock:
            _reports_store[event_id] = stored_event

        self._send_json(
            201,
            {
                "event_id": event_id,
                "ip_addresses": None,
                "resolved_at": None,
            },
        )


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def create_server(host: str = HOST, port: int = PORT) -> ThreadingHTTPServer:
    """Create and return the configured ThreadingHTTPServer instance."""
    return ThreadingHTTPServer((host, port), ClipSecureHandler)


def main() -> None:
    servers: list[ThreadingHTTPServer] = [create_server(HOST, PORT)]

    if HOST == "localhost" and socket.has_ipv6:
        try:
            ipv6_server = _IPv6ThreadingHTTPServer(("::1", PORT), ClipSecureHandler)
            threading.Thread(target=ipv6_server.serve_forever, daemon=True).start()
            servers.append(ipv6_server)
        except OSError:
            pass

    print(f"ClipSecure local backend listening on http://{HOST}:{PORT}", flush=True)
    try:
        servers[0].serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for srv in servers:
            srv.server_close()


if __name__ == "__main__":
    main()
