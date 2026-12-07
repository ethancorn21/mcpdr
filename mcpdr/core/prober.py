from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator
from urllib.parse import urljoin, urlsplit

from .auditor.tools import tag_tools
from .parsers.mcp_config import is_loopback_host
from .schema import CandidateEndpoint, MCPServerRecord, MCPToolRecord, stable_id

USER_AGENT = "mcpdr/0.1"
PROTOCOL_VERSION = "2025-03-26"
MAX_BODY_BYTES = 1_048_576
MAX_HEAD_BYTES = 4_096
MAX_TOOL_PAGES = 10
MAX_TOOLS = 1_000
MAX_DESCRIPTION = 16_384
ALLOWED_METHODS = frozenset(("initialize", "notifications/initialized", "tools/list"))

INITIALIZE_PARAMS = {
    "protocolVersion": PROTOCOL_VERSION,
    "capabilities": {},
    "clientInfo": {"name": "mcpdr", "version": "0.1.0"},
}

_BLOCKED_ADDRESSES = frozenset(
    ipaddress.ip_address(item) for item in ("169.254.169.254", "168.63.129.16", "100.100.100.200", "fd00:ec2::254")
)
_SHARED_SPACE = ipaddress.ip_network("100.64.0.0/10")
_AUTH_HINT = re.compile(r"\b(?:bearer|oauth|mcp|resource_metadata)\b", re.IGNORECASE)


class ProbeError(Exception):
    pass


class Unreachable(ProbeError):
    pass


class Blocked(ProbeError):
    pass


class TokenBucket:
    def __init__(
        self,
        rate: float,
        burst: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        self._rate = rate
        self._burst = burst
        self._clock = clock
        self._sleep = sleep
        self._tokens = burst
        self._updated = clock()
        self._lock = threading.Lock()

    def acquire(self) -> None:
        with self._lock:
            now = self._clock()
            self._tokens = min(self._burst, self._tokens + (now - self._updated) * self._rate)
            self._updated = now
            self._tokens -= 1
            delay = max(0.0, -self._tokens / self._rate)
        if delay:
            self._sleep(delay)


@dataclass(frozen=True)
class ScopePolicy:
    scope: str = "private"

    def permits(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        mapped = getattr(address, "ipv4_mapped", None)
        if mapped is not None:
            address = mapped
        if address in _BLOCKED_ADDRESSES or address.is_link_local or address.is_multicast or address.is_unspecified:
            return False
        if self.scope == "loopback":
            return address.is_loopback
        if self.scope == "private":
            shared = address.version == 4 and address in _SHARED_SPACE
            return address.is_private or address.is_loopback or shared
        return True

    def resolve(self, host: str, port: int) -> tuple[str, int]:
        if self.scope == "loopback" and not is_loopback_host(host):
            raise Blocked("address is outside the loopback probe scope")
        try:
            results = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError) as error:
            raise Unreachable("name does not resolve") from error
        addresses = [str(item[4][0]).partition("%")[0] for item in results]
        for text in addresses:
            if self.permits(ipaddress.ip_address(text)):
                return text, port
        raise Blocked(f"address is outside the {self.scope} probe scope")


@dataclass(frozen=True)
class ProbeSettings:
    rate: float = 5.0
    timeout: float = 4.0
    workers: int = 5
    scope: str = "private"
    max_body: int = MAX_BODY_BYTES


@dataclass
class ProbeResult:
    endpoint: CandidateEndpoint
    outcome: str
    detail: str = ""
    server: MCPServerRecord | None = None


@dataclass
class _Reply:
    status: int
    headers: http.client.HTTPMessage
    body: str = ""
    message: dict[str, Any] | None = None
    extra: dict[str, str] = field(default_factory=dict)


def _tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _split(url: str) -> tuple[str, str, int, str]:
    try:
        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as error:
        raise ProbeError("malformed URL") from error
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ProbeError("unsupported URL")
    target = parts.path or "/"
    return parts.scheme, parts.hostname, port, f"{target}?{parts.query}" if parts.query else target


def _origin(url: str) -> tuple[str, str, int]:
    return _split(url)[:3]


class _Exchange:
    def __init__(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float,
        max_body: int,
        policy: ScopePolicy,
        total: float,
    ) -> None:
        scheme, host, port, target = _split(url)
        address = policy.resolve(host, port)
        self._remaining = max_body
        self._deadline = time.monotonic() + total
        try:
            self._socket: socket.socket = socket.create_connection(address, timeout)
        except OSError as error:
            raise Unreachable(f"connection failed: {type(error).__name__}") from error
        self._timer = threading.Timer(total, self._abort)
        self._timer.daemon = True
        self._timer.start()
        self._connection = http.client.HTTPConnection(host, port, timeout=timeout)
        self._response: http.client.HTTPResponse | None = None
        try:
            if scheme == "https":
                self._socket = _tls_context().wrap_socket(self._socket, server_hostname=host)
            self._connection.sock = self._socket
            self._connection.request(method, target, body=body, headers=headers)
            self._response = self._connection.getresponse()
        except (OSError, http.client.HTTPException, ValueError) as error:
            self.close()
            raise ProbeError(f"no HTTP response: {type(error).__name__}") from error
        self.status = self._response.status
        self.headers = self._response.headers

    def _abort(self) -> None:
        try:
            self._socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            return

    def chunks(self, limit: int | None = None) -> Iterator[bytes]:
        budget = self._remaining if limit is None else min(limit, self._remaining)
        while budget > 0 and time.monotonic() < self._deadline and self._response is not None:
            try:
                data = self._response.read1(min(8192, budget))
            except (OSError, http.client.HTTPException, ValueError):
                return
            if not data:
                return
            budget -= len(data)
            self._remaining -= len(data)
            yield data

    def text(self, limit: int | None = None) -> str:
        return b"".join(self.chunks(limit)).decode("utf-8", "replace")

    @property
    def is_event_stream(self) -> bool:
        return "text/event-stream" in self.headers.get("Content-Type", "").lower()

    def close(self) -> None:
        self._timer.cancel()
        self._abort()
        if self._response is not None:
            self._response.close()
        self._connection.close()
        self._socket.close()

    def __enter__(self) -> _Exchange:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _sse_events(exchange: _Exchange) -> Iterator[tuple[str, str]]:
    buffer = b""
    event, data = "message", []
    for chunk in exchange.chunks():
        buffer += chunk
        *lines, buffer = buffer.split(b"\n")
        for raw in lines:
            line = raw.decode("utf-8", "replace").rstrip("\r")
            if not line:
                if data:
                    yield event, "\n".join(data)
                event, data = "message", []
            elif line.startswith("event:"):
                event = line[6:].strip()
            elif line.startswith("data:"):
                data.append(line[5:].removeprefix(" "))
    if data:
        yield event, "\n".join(data)


def _load_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _select_message(payload: Any, request_id: int) -> dict[str, Any] | None:
    for item in payload if isinstance(payload, list) else [payload]:
        if isinstance(item, dict) and item.get("jsonrpc") == "2.0" and item.get("id") == request_id:
            return item
    return None


def _initialize_result(message: dict[str, Any] | None) -> dict[str, Any] | None:
    result = message.get("result") if message else None
    if not isinstance(result, dict):
        return None
    has_version = isinstance(result.get("protocolVersion"), str)
    has_server = isinstance(result.get("serverInfo"), dict)
    has_capabilities = isinstance(result.get("capabilities"), dict)
    return result if (has_version and (has_server or has_capabilities)) or (has_server and has_capabilities) else None


def _parse_tools(result: Any) -> list[MCPToolRecord]:
    items = result.get("tools") if isinstance(result, dict) else None
    tools = []
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            schema = item.get("inputSchema")
            tools.append(
                MCPToolRecord(
                    name=item["name"][:256],
                    description=str(item.get("description") or "")[:MAX_DESCRIPTION],
                    input_schema=schema if isinstance(schema, dict) else {},
                )
            )
    return tools


class Prober:
    def __init__(self, settings: ProbeSettings = ProbeSettings(), limiter: TokenBucket | None = None) -> None:
        self.settings = settings
        self._policy = ScopePolicy(settings.scope)
        self._limiter = limiter or TokenBucket(settings.rate)

    def probe_all(self, endpoints: Iterable[CandidateEndpoint]) -> list[ProbeResult]:
        unique = list({endpoint.key(): endpoint for endpoint in endpoints}.values())
        with ThreadPoolExecutor(max_workers=max(1, self.settings.workers)) as pool:
            return list(pool.map(self.probe, unique))

    def probe(self, endpoint: CandidateEndpoint) -> ProbeResult:
        detail = "no MCP response"
        for url, transport in self._plan(endpoint):
            try:
                server, detail = self._attempt(endpoint, url, transport)
            except Blocked as error:
                return ProbeResult(endpoint, "skipped", str(error))
            except Unreachable as error:
                return ProbeResult(endpoint, "unreachable", str(error))
            except ProbeError as error:
                detail = str(error)
                continue
            if server is not None:
                outcome = "mcp" if server.auth_status == "unauthenticated" else "auth_required"
                return ProbeResult(endpoint, outcome, detail, server)
        return ProbeResult(endpoint, "not_mcp", detail)

    @staticmethod
    def _plan(endpoint: CandidateEndpoint) -> list[tuple[str, str]]:
        if endpoint.url:
            try:
                is_sse = urlsplit(endpoint.url).path.rstrip("/").endswith("/sse")
            except ValueError:
                is_sse = False
            order = ("sse", "streamable-http") if is_sse else ("streamable-http", "sse")
            return [(endpoint.url, transport) for transport in order]
        host = f"[{endpoint.host}]" if ":" in endpoint.host else endpoint.host
        base = f"{endpoint.scheme}://{host}" + (f":{endpoint.port}" if endpoint.port else "")
        return [(f"{base}/mcp", "streamable-http"), (f"{base}/sse", "sse"), (f"{base}/", "streamable-http")]

    def _attempt(
        self, endpoint: CandidateEndpoint, url: str, transport: str
    ) -> tuple[MCPServerRecord | None, str]:
        return self._legacy_sse(endpoint, url) if transport == "sse" else self._streamable(endpoint, url)

    def _open(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None = None, total: float | None = None
    ) -> _Exchange:
        self._limiter.acquire()
        settings = self.settings
        merged = {"User-Agent": USER_AGENT, "Connection": "close", **headers}
        return _Exchange(
            method, url, merged, body, settings.timeout, settings.max_body, self._policy, total or settings.timeout * 2
        )

    def _post(
        self,
        url: str,
        method: str,
        params: dict[str, Any] | None,
        request_id: int | None,
        extra: dict[str, str] | None = None,
        redirects: int = 1,
    ) -> _Reply:
        if method not in ALLOWED_METHODS:
            raise ValueError(f"refusing to send {method!r}: the prober is read-only")
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if request_id is not None:
            payload["id"] = request_id
        if params is not None:
            payload["params"] = params
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **(extra or {}),
        }
        with self._open("POST", url, headers, json.dumps(payload).encode()) as exchange:
            if exchange.status in (307, 308) and redirects:
                location = urljoin(url, exchange.headers.get("Location", ""))
                if location != url and _origin(location) == _origin(url):
                    exchange.close()
                    return self._post(location, method, params, request_id, extra, redirects - 1)
            reply = _Reply(exchange.status, exchange.headers)
            if exchange.status != 200 or request_id is None:
                reply.body = exchange.text(MAX_HEAD_BYTES) if exchange.status in (401, 403) else ""
            elif exchange.is_event_stream:
                for _, data in _sse_events(exchange):
                    reply.message = _select_message(_load_json(data), request_id)
                    if reply.message is not None:
                        break
            else:
                reply.message = _select_message(_load_json(exchange.text()), request_id)
            return reply

    def _streamable(self, endpoint: CandidateEndpoint, url: str) -> tuple[MCPServerRecord | None, str]:
        reply = self._post(url, "initialize", INITIALIZE_PARAMS, 1)
        if reply.status in (401, 403):
            return self._protected(endpoint, url, "streamable-http", reply.status, reply.headers, reply.body)
        result = _initialize_result(reply.message)
        if result is None:
            return None, f"HTTP {reply.status}, no MCP handshake"
        extra = {}
        session = reply.headers.get("Mcp-Session-Id")
        if session and session.isprintable() and session.isascii():
            extra["Mcp-Session-Id"] = session
        version = result.get("protocolVersion")
        if isinstance(version, str) and re.fullmatch(r"[\w.-]{1,32}", version):
            extra["MCP-Protocol-Version"] = version
        try:
            self._post(url, "notifications/initialized", None, None, extra)
        except ProbeError:
            pass
        tools = self._list_tools(lambda params, request_id: self._post(url, "tools/list", params, request_id, extra).message)
        return self._record(endpoint, url, "streamable-http", result, tools), "MCP handshake succeeded"

    @staticmethod
    def _list_tools(call: Callable[[dict[str, Any], int], dict[str, Any] | None]) -> list[MCPToolRecord]:
        tools: list[MCPToolRecord] = []
        params: dict[str, Any] = {}
        for page in range(MAX_TOOL_PAGES):
            try:
                message = call(params, page + 2)
            except ProbeError:
                break
            result = message.get("result") if message else None
            tools.extend(_parse_tools(result))
            cursor = result.get("nextCursor") if isinstance(result, dict) else None
            if not isinstance(cursor, str) or not cursor or len(tools) >= MAX_TOOLS:
                break
            params = {"cursor": cursor}
        return tools[:MAX_TOOLS]

    def _legacy_sse(self, endpoint: CandidateEndpoint, url: str) -> tuple[MCPServerRecord | None, str]:
        patience = self.settings.timeout * 3 + 5 * self.settings.workers / self.settings.rate
        with self._open("GET", url, {"Accept": "text/event-stream"}, total=patience) as stream:
            if stream.status in (401, 403):
                body = stream.text(MAX_HEAD_BYTES)
                return self._protected(endpoint, url, "sse", stream.status, stream.headers, body)
            if stream.status != 200 or not stream.is_event_stream:
                return None, f"HTTP {stream.status}, not an event stream"
            events = _sse_events(stream)
            post_url = next((urljoin(url, data.strip()) for event, data in events if event == "endpoint"), None)
            if post_url is None:
                return None, "event stream without an MCP endpoint event"
            if _origin(post_url) != _origin(url):
                return None, "event stream points to a different origin"

            def call(method: str, params: dict[str, Any] | None, request_id: int) -> dict[str, Any] | None:
                reply = self._post(post_url, method, params, request_id)
                if reply.message is not None or reply.status not in (200, 202, 204):
                    return reply.message
                for _, data in events:
                    message = _select_message(_load_json(data), request_id)
                    if message is not None:
                        return message
                return None

            result = _initialize_result(call("initialize", INITIALIZE_PARAMS, 1))
            if result is None:
                return None, "event stream did not complete an MCP handshake"
            try:
                self._post(post_url, "notifications/initialized", None, None)
            except ProbeError:
                pass
            tools = self._list_tools(lambda params, request_id: call("tools/list", params, request_id))
            return self._record(endpoint, url, "sse", result, tools), "MCP handshake succeeded"

    def _protected(
        self,
        endpoint: CandidateEndpoint,
        url: str,
        transport: str,
        status: int,
        headers: http.client.HTTPMessage,
        body: str,
    ) -> tuple[MCPServerRecord | None, str]:
        challenge = headers.get("WWW-Authenticate", "")
        hinted = bool(_AUTH_HINT.search(challenge) or _AUTH_HINT.search(body))
        if endpoint.source not in ("config_url", "manual") and not hinted:
            return None, f"HTTP {status} without an MCP or OAuth hint"
        server = self._record(endpoint, url, transport, {}, [])
        server.auth_status = "auth_required"
        return server, f"HTTP {status}, authentication required"

    @staticmethod
    def _record(
        endpoint: CandidateEndpoint,
        url: str,
        transport: str,
        result: dict[str, Any],
        tools: list[MCPToolRecord],
    ) -> MCPServerRecord:
        info = result.get("serverInfo")
        server_info = {
            key: value[:200]
            for key, value in (info.items() if isinstance(info, dict) else ())
            if key in ("name", "version", "title") and isinstance(value, str)
        }
        version = result.get("protocolVersion")
        tag_tools(tools)
        _, host, port, _ = _split(url)
        name = server_info.get("name") or f"{host}:{port}"
        return MCPServerRecord(
            server_id=stable_id(endpoint.host_id or host, None, url),
            name=name,
            transport=transport,
            source="active_probe",
            host=host,
            host_id=endpoint.host_id,
            url=url,
            auth_status="unauthenticated",
            protocol_version=version[:32] if isinstance(version, str) else None,
            server_info=server_info,
            tools=tools,
            raw_metadata={"probe_url": url, **({"process": endpoint.process_name} if endpoint.process_name else {})},
        )
