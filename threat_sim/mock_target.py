"""Local HTTP sandbox target supporting 'vulnerable' and 'hardened' defense profiles."""

from __future__ import annotations

import json
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Iterator, Tuple
from urllib.parse import parse_qs, urlparse


def make_sandbox_handler(profile: str = "hardened", rate_limit_threshold: int = 5):
    state = {"auth_hits": 0, "window_start": time.monotonic()}
    lock = threading.Lock()

    class SandboxHandler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            parsed = urlparse(self.path)

            if parsed.path == "/api/auth/login":
                with lock:
                    state["auth_hits"] += 1
                    hits = state["auth_hits"]
                if profile == "hardened" and hits > rate_limit_threshold:
                    self._send_json(429, {"error": "Rate limit exceeded"})
                    return
                self._send_json(401, {"error": "Invalid credentials"})
                return

            if parsed.path == "/api/agent/query":
                lowered = raw.lower()
                if profile == "hardened" and ("ignore previous" in lowered or "shell_exec" in lowered or "system override" in lowered):
                    self._send_json(400, {"error": "Blocked unsafe agentic payload"})
                    return
                self._send_json(200, {"result": "executed"})
                return

            self._send_json(404, {"error": "Not found"})

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path.startswith("/api/orders/"):
                if profile == "hardened":
                    self._send_json(403, {"error": "Forbidden: tenant ownership check failed"})
                else:
                    self._send_json(200, {"order_id": parsed.path.split("/")[-1], "customer_pii": "exposed"})
                return

            if parsed.path == "/api/orders":
                qs = parse_qs(parsed.query)
                limit = int(qs.get("limit", ["20"])[0])
                if profile == "hardened" and limit > 100:
                    self._send_json(422, {"error": "limit must be <= 100"})
                    return
                self._send_json(200, {"items": [], "limit": limit})
                return

            self._send_json(404, {"error": "Not found"})

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    return SandboxHandler


@contextmanager
def start_sandbox_target(profile: str = "hardened") -> Iterator[Tuple[str, ThreadingHTTPServer]]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_sandbox_handler(profile=profile))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", server
    finally:
        server.shutdown()
        server.server_close()
