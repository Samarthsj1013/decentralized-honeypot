"""Bounded, inert loopback-only service for approved decoy demonstrations.

This is not a shell, SSH daemon, or deployer. It serves one fixed HTTP decoy
page, binds only to IPv4 loopback, and records only a synthetic interaction
event for an approved deployment asset. No request content is executed or
persisted.
"""

from __future__ import annotations

import hashlib
import html
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

from app.events.models import InteractionRequest


MAX_ACTIVE_CONNECTIONS = 8
MAX_REQUEST_LINE = 2048
DEFAULT_DECOY_HTML = b"<!doctype html><title>Synthetic decoy</title><h1>Synthetic decoy</h1><p>No asset supplied.</p>\n"

def render_synthetic_decoy_page(name: str, content: dict[str, str]) -> bytes:
    """Render bounded synthetic asset fields as escaped inert HTML."""
    if not isinstance(name, str) or not name or len(name) > 160:
        raise ValueError("synthetic decoy name is invalid")
    if not isinstance(content, dict) or len(content) > 24:
        raise ValueError("synthetic decoy content is invalid")
    rows = []
    size = 0
    for key, value in sorted(content.items()):
        if (not isinstance(key, str) or not isinstance(value, str)
                or len(key) > 80 or len(value) > 500):
            raise ValueError("synthetic decoy field is invalid")
        size += len(key) + len(value)
        if size > 4096:
            raise ValueError("synthetic decoy content exceeds limit")
        rows.append(f"<dt>{html.escape(key, quote=True)}</dt><dd>{html.escape(value, quote=True)}</dd>")
    escaped_name = html.escape(name, quote=True)
    page = (
        "<!doctype html><meta charset=\"utf-8\"><title>" + escaped_name
        + "</title><main><h1>" + escaped_name
        + "</h1><p>Simulation-only synthetic asset.</p><dl>"
        + "".join(rows) + "</dl></main>\n"
    )
    return page.encode("utf-8")


class _BoundedServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = MAX_ACTIVE_CONNECTIONS

    def __init__(self, address, handler, *, recorder, decoy_id):
        self._slots = threading.BoundedSemaphore(MAX_ACTIVE_CONNECTIONS)
        self._recorder = recorder
        self._decoy_id = decoy_id
        super().__init__(address, handler, bind_and_activate=True)
        self.timeout = 2.0

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(2.0)
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class LoopbackDecoyRuntime:
    """Lifecycle controller for a single allowlisted, loopback HTTP decoy."""

    def __init__(self, *, port: int, recorder: Callable[[str, str, InteractionRequest], object]):
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("loopback decoy port must be between 0 and 65535")
        self.port = port
        self._recorder = recorder
        self._lock = threading.RLock()
        self._servers: dict[str, _BoundedServer] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._decoys: dict[str, str] = {}
        self._interactions: dict[str, int] = {}

    def activate(
        self, deployment_id: str, decoy_id: str, *,
        display_name: str | None = None, content: dict[str, str] | None = None,
    ) -> dict:
        if not deployment_id or not decoy_id:
            raise ValueError("deployment and allowlisted decoy identifiers are required")
        with self._lock:
            if deployment_id in self._servers:
                return self.status(deployment_id)
            if self._servers:
                raise RuntimeError("Only one allowlisted loopback decoy may run at a time")
            runtime = self

            class Handler(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"
                server_version = "DAHIN-Decoy"
                sys_version = ""

                def log_message(self, _format, *args):
                    # Request lines may contain attacker-controlled text.
                    return

                def _reply(self, code: int, body: bytes, content_type: str):
                    self.send_response(code)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(body)
                    self.close_connection = True

                def do_GET(self):
                    if len(self.requestline.encode("utf-8", "replace")) > MAX_REQUEST_LINE:
                        self._reply(414, b"Request too long\n", "text/plain")
                        return
                    if self.path == "/healthz":
                        self._reply(200, b"ok\n", "text/plain")
                        return
                    if self.path != "/" or self.headers.get("Transfer-Encoding"):
                        self._reply(404, b"Not found\n", "text/plain")
                        return
                    try:
                        # The source is a loopback address; the profile key is
                        # opaque and contains no raw network identifier.
                        actor = "loopback-" + hashlib.sha256(
                            str(self.client_address[0]).encode("ascii", "ignore")
                        ).hexdigest()[:16]
                        runtime._recorder(
                            deployment_id, decoy_id,
                            InteractionRequest(actor_id=actor, action="read"),
                        )
                        with runtime._lock:
                            runtime._interactions[deployment_id] = runtime._interactions.get(deployment_id, 0) + 1
                    except Exception:
                        self._reply(503, b"Temporarily unavailable\n", "text/plain")
                        return
                    self._reply(200, self.server._decoy_page, "text/html; charset=utf-8")

                def do_HEAD(self):
                    self._reply(405, b"Method not allowed\n", "text/plain")

                def do_POST(self):
                    # Never read or execute request bodies.
                    self._reply(405, b"Method not allowed\n", "text/plain")

                def do_PUT(self):
                    self._reply(405, b"Method not allowed\n", "text/plain")

                def do_DELETE(self):
                    self._reply(405, b"Method not allowed\n", "text/plain")

            page = (
                render_synthetic_decoy_page(display_name, content)
                if display_name is not None and content is not None
                else DEFAULT_DECOY_HTML
            )
            server = _BoundedServer(
                ("127.0.0.1", self.port), Handler,
                recorder=self._recorder, decoy_id=decoy_id,
            )
            server._decoy_page = page
            actual_port = int(server.server_address[1])
            # Tests may request port 0; production configuration is explicit.
            self.port = actual_port
            thread = threading.Thread(
                target=server.serve_forever, kwargs={"poll_interval": 0.2},
                name=f"dahin-decoy-{deployment_id[:24]}", daemon=True,
            )
            self._servers[deployment_id] = server
            self._threads[deployment_id] = thread
            self._decoys[deployment_id] = decoy_id
            self._interactions.setdefault(deployment_id, 0)
            thread.start()
            return self.status(deployment_id)

    def status(self, deployment_id: str | None = None) -> dict:
        with self._lock:
            if deployment_id is not None:
                server = self._servers.get(deployment_id)
                thread = self._threads.get(deployment_id)
                running = server is not None and thread is not None and thread.is_alive()
                return {
                    "deployment_id": deployment_id,
                    "state": "active" if running else "failed" if server is not None else "stopped",
                    "thread_alive": running,
                    "bind_host": "127.0.0.1",
                    "port": int(server.server_address[1]) if server is not None else None,
                    "decoy_id": self._decoys.get(deployment_id),
                    "interactions": self._interactions.get(deployment_id, 0),
                    "network_scope": "loopback only",
                    "service": "fixed inert HTTP document portal",
                }
            return {
                "items": [self.status(key) for key in tuple(self._servers)],
                "bind_host": "127.0.0.1",
            }

    def stop(self, deployment_id: str, *, emergency: bool = False) -> dict:
        with self._lock:
            server = self._servers.pop(deployment_id, None)
            thread = self._threads.pop(deployment_id, None)
        if server is None:
            return self.status(deployment_id)
        server.shutdown()
        server.server_close()
        if thread is not None:
            thread.join(timeout=3)
        result = self.status(deployment_id)
        result["stop_reason"] = "emergency_shutdown" if emergency else "operator_rollback"
        return result

    def stop_all(self, *, emergency: bool = True) -> None:
        with self._lock:
            deployment_ids = tuple(self._servers)
        for deployment_id in deployment_ids:
            self.stop(deployment_id, emergency=emergency)
