"""Pure-stdlib MCP Streamable HTTP / SSE reverse proxy (`memwall gateway --http`).

Wraps remote HTTP/HTTPS MCP servers (2025-06-18, 2025-11-25, stateless 2026-07-28)
through the exact same Gateway inspection, coalition window, ToolPinStore, lockfile,
and read-annotation pipeline:
- Enforces Origin header validation (HTTP 403 DNS-rebinding defense).
- Enforces 1 MiB request body limit before JSON parsing.
- Isolates ProvenanceStore & coalition sessions per Mcp-Session-Id.
- Supports optional X-Memwall-Provenance signed cross-agent envelopes.
- Mediates both application/json and text/event-stream (SSE) responses.
- Scrubs Authorization and Cookie headers from audit logs.
"""
from __future__ import annotations

import http.client
import json
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import urlparse

from . import multiagent
from .contracts import MAX_REQUEST_BYTES
from .gateway import Gateway
from .policy import Policy

_LOOPBACK_ORIGINS = {"http://localhost", "https://localhost", "http://127.0.0.1", "https://127.0.0.1", "http://[::1]"}


def is_allowed_origin(origin: Optional[str], allowed_origins: Optional[set[str]] = None) -> bool:
    """Reject cross-origin browser requests to prevent local MCP DNS rebinding."""
    if not origin:
        return True  # Non-browser native MCP clients omit Origin.
    parsed = urlparse(origin.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    base = f"{parsed.scheme}://{host}" + (f":{parsed.port}" if parsed.port else "")
    return bool(allowed_origins and (origin.strip() in allowed_origins or base in allowed_origins))


def mediate_sse_stream(raw_sse: bytes, mediator_fn) -> bytes:
    """Mediate every JSON-RPC `data:` line inside a text/event-stream response."""
    out_lines = []
    for raw_line in raw_sse.splitlines(keepends=True):
        if raw_line.startswith(b"data:"):
            payload = raw_line[5:].strip()
            if payload.startswith(b"{"):
                mediated = mediator_fn(payload + b"\n").rstrip(b"\r\n")
                out_lines.append(b"data: " + mediated + b"\n")
                continue
        out_lines.append(raw_line)
    return b"".join(out_lines)


class _BufferStdin:
    """In-memory sink capturing forwarded JSON-RPC bytes from Gateway."""

    def __init__(self):
        self.chunks: list[bytes] = []

    def write(self, data) -> int:
        raw = bytes(data)
        self.chunks.append(raw)
        return len(raw)

    def flush(self) -> None:
        pass

    def pop_all(self) -> bytes:
        out = b"".join(self.chunks)
        self.chunks.clear()
        return out


class HttpGatewaySessionPool:
    """Per-Mcp-Session-Id Gateway instances sharing one StateStore and policy."""

    def __init__(
        self,
        upstream_url: str,
        *,
        state_dir: str = ".memwall",
        policy: Optional[Policy] = None,
        profile=None,
        judge_enabled: bool = False,
        judge_model: Optional[str] = None,
        judge_provider: Optional[str] = None,
        judge_url: Optional[str] = None,
        judge_untrusted: bool = False,
        pin_tools: bool = False,
        strict_pins: bool = False,
        lockfile_path: Optional[str] = None,
        annotate_reads: bool = False,
        allowed_origins: Optional[set[str]] = None,
        timeout: float = 30.0,
    ):
        parsed = urlparse(upstream_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"unsupported upstream MCP URL: {upstream_url}")
        self.upstream_url = upstream_url
        self.parsed = parsed
        self.state_dir = state_dir
        self.policy = policy or Policy()
        self.profile = profile
        self.judge_enabled = judge_enabled
        self.judge_model = judge_model
        self.judge_provider = judge_provider
        self.judge_url = judge_url
        self.judge_untrusted = judge_untrusted
        self.pin_tools = pin_tools
        self.strict_pins = strict_pins
        self.lockfile_path = lockfile_path
        self.annotate_reads = annotate_reads
        self.allowed_origins = set(allowed_origins or ())
        self.timeout = timeout
        self._lock = threading.Lock()
        self._sessions: dict[str, tuple[Gateway, _BufferStdin, list[dict]]] = {}

    def _get_session(self, session_id: str) -> tuple[Gateway, _BufferStdin, list[dict]]:
        sid = (session_id or "http-default").strip()[:128] or "http-default"
        with self._lock:
            item = self._sessions.get(sid)
            if item is not None:
                return item
            sink = _BufferStdin()
            replies: list[dict] = []
            gw = Gateway(
                ["http-upstream"],
                state_dir=self.state_dir,
                policy=self.policy,
                judge_enabled=self.judge_enabled,
                judge_model=self.judge_model,
                profile=self.profile,
                judge_provider=self.judge_provider,
                judge_url=self.judge_url,
                judge_untrusted=self.judge_untrusted,
                pin_tools=self.pin_tools,
                strict_pins=self.strict_pins,
                lockfile_path=self.lockfile_path,
                annotate_reads=self.annotate_reads,
                session_id=sid,
            )
            gw.proc = type("_Proc", (), {"stdin": sink})()
            gw._reply = replies.append
            self._sessions[sid] = (gw, sink, replies)
            return gw, sink, replies

    def mediate_request(self, raw_body: bytes, *, session_id: str = "http-default",
                        provenance_header: Optional[str] = None) -> tuple[Optional[bytes], Optional[dict], Gateway]:
        """Inspect incoming JSON-RPC body. Returns (forwarded_bytes_or_None, local_reply_or_None, gw)."""
        gw, sink, replies = self._get_session(session_id)
        with self._lock:
            replies.clear()
            sink.pop_all()
            if provenance_header:
                try:
                    env = multiagent.decode_envelope_header(provenance_header)
                    ok, tier, _ = multiagent.verify_envelope(env)
                    if not ok or tier == "TIER_2_TAINTED":
                        from .provenance import ProvenanceStore
                        ProvenanceStore(self.state_dir).mark_tainted(session_id, "http_envelope", "tainted_envelope")
                except ValueError:
                    from .provenance import ProvenanceStore
                    ProvenanceStore(self.state_dir).mark_tainted(session_id, "http_envelope", "invalid_envelope")
            gw._handle_client(raw_body)
            forwarded = sink.pop_all()
            if replies:
                return None, replies[-1], gw
            return forwarded if forwarded else None, None, gw

    def forward_upstream(self, method: str, path: str, body: Optional[bytes],
                         headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        """Forward an HTTP request to the configured upstream MCP server."""
        conn_cls = http.client.HTTPSConnection if self.parsed.scheme == "https" else http.client.HTTPConnection
        kwargs = {"timeout": self.timeout}
        if self.parsed.scheme == "https":
            kwargs["context"] = ssl.create_default_context()
        conn = conn_cls(self.parsed.hostname, self.parsed.port, **kwargs)
        try:
            target_path = self.parsed.path or "/"
            if path and path != "/" and not target_path.endswith(path):
                target_path = target_path.rstrip("/") + "/" + path.lstrip("/")
            if self.parsed.query:
                target_path = f"{target_path}?{self.parsed.query}"
            fwd_headers = {
                k: v for k, v in headers.items()
                if k.lower() not in {"host", "content-length", "connection", "transfer-encoding"}
            }
            fwd_headers["Host"] = self.parsed.netloc
            if body is not None:
                fwd_headers["Content-Length"] = str(len(body))
            conn.request(method, target_path, body=body, headers=fwd_headers)
            resp = conn.getresponse()
            resp_body = resp.read(MAX_REQUEST_BYTES * 4)
            resp_headers = {k: v for k, v in resp.getheaders() if k.lower() not in {"transfer-encoding", "connection", "content-length"}}
            return resp.status, resp_headers, resp_body
        finally:
            conn.close()


def make_http_server(bind_host: str, bind_port: int, pool: HttpGatewaySessionPool) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer bound to (bind_host, bind_port) backed by pool."""

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            # Never log raw request headers (Authorization/Cookie) to stderr.
            pass

        def _check_origin(self) -> bool:
            if not is_allowed_origin(self.headers.get("Origin"), pool.allowed_origins):
                err = json.dumps({"error": "forbidden origin (DNS rebinding protection)"}).encode("utf-8")
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return False
            return True

        def do_POST(self):
            if not self._check_origin():
                return
            try:
                clen = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                clen = -1
            if clen < 0 or clen > MAX_REQUEST_BYTES:
                err = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "request exceeds 1 MiB"}}).encode("utf-8")
                self.send_response(413)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return
            raw = self.rfile.read(clen) if clen else b""
            sid = self.headers.get("Mcp-Session-Id") or "http-default"
            prov_hdr = self.headers.get("X-Memwall-Provenance")
            forwarded, local_reply, gw = pool.mediate_request(raw, session_id=sid, provenance_header=prov_hdr)
            if local_reply is not None:
                payload = json.dumps(local_reply, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if forwarded is None:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            try:
                status, resp_headers, resp_body = pool.forward_upstream(
                    "POST", self.path, forwarded, dict(self.headers.items())
                )
            except Exception as exc:
                err = json.dumps({
                    "jsonrpc": "2.0", "id": None,
                    "error": {"code": -32603, "message": f"memwall upstream error: {exc}"},
                }).encode("utf-8")
                self.send_response(502)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return

            ctype = ""
            for k, v in resp_headers.items():
                if k.lower() == "content-type":
                    ctype = v.lower()
                    break
            if gw.pin_tools or gw.annotate_reads:
                if "text/event-stream" in ctype:
                    resp_body = mediate_sse_stream(resp_body, gw._mediate_backend_response)
                elif resp_body.lstrip().startswith(b"{"):
                    resp_body = gw._mediate_backend_response(resp_body).rstrip(b"\n")

            self.send_response(status)
            for k, v in resp_headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)

        def do_GET(self):
            if not self._check_origin():
                return
            try:
                status, resp_headers, resp_body = pool.forward_upstream("GET", self.path, None, dict(self.headers.items()))
            except Exception as exc:
                err = json.dumps({"error": f"memwall upstream error: {exc}"}).encode("utf-8")
                self.send_response(502)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return
            self.send_response(status)
            for k, v in resp_headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)

        def do_DELETE(self):
            if not self._check_origin():
                return
            try:
                status, resp_headers, resp_body = pool.forward_upstream("DELETE", self.path, None, dict(self.headers.items()))
            except Exception as exc:
                err = json.dumps({"error": f"memwall upstream error: {exc}"}).encode("utf-8")
                self.send_response(502)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(err)))
                self.end_headers()
                self.wfile.write(err)
                return
            self.send_response(status)
            for k, v in resp_headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)

    return ThreadingHTTPServer((bind_host, bind_port), _Handler)


def serve_http_gateway(bind: str, upstream_url: str, **pool_kwargs) -> int:
    host, _, port_str = bind.rpartition(":")
    if not host:
        host, port = "127.0.0.1", int(port_str)
    else:
        port = int(port_str)
    pool = HttpGatewaySessionPool(upstream_url, **pool_kwargs)
    server = make_http_server(host, port, pool)
    print(f"memwall gateway --http: listening on http://{host}:{port} -> {upstream_url}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
