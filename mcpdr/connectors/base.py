from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping, Protocol

from mcpdr.core.harnesses import process_stems
from mcpdr.core.parsers.mcp_config import is_loopback_host
from mcpdr.core.redaction import redact_text
from mcpdr.core.rules import siem_patterns
from mcpdr.core.schema import CandidateEndpoint, HostRecord, ProcessObservation

MAX_RESPONSE_BYTES = 64 * 1024 * 1024
RETRYABLE = frozenset((429, 502, 503, 504))

Row = dict[str, Any]
FieldMap = Mapping[str, tuple[str, ...]]


class ConnectorError(RuntimeError):
    pass


class Credentials(Protocol):
    def get(self, key: str) -> str | None: ...


@dataclass
class HttpResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes

    def json(self) -> Any:
        try:
            return json.loads(self.body or b"null")
        except (ValueError, RecursionError) as error:
            raise ConnectorError("the API returned something other than JSON") from error

    def require(self, context: str) -> HttpResponse:
        if 200 <= self.status < 300:
            return self
        if 300 <= self.status < 400:
            raise ConnectorError(f"{context}: the API redirected elsewhere; check the base URL or cloud region")
        excerpt = redact_text(self.body[:400].decode("utf-8", "replace")).strip()
        raise ConnectorError(f"{context}: HTTP {self.status} {excerpt}".rstrip())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_: Any, **__: Any) -> None:
        return None


def secure_base_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ConnectorError(f"invalid base URL {redact_text(url)!r}")
    if parts.scheme == "http" and not is_loopback_host(parts.hostname):
        raise ConnectorError("refusing to send credentials over plaintext http; use an https base URL")
    return url.strip().rstrip("/")


class HttpClient:
    def __init__(
        self, timeout: float = 60.0, max_retries: int = 3, sleep: Callable[[float], None] = time.sleep
    ) -> None:
        self._timeout = timeout
        self._max_retries = max_retries
        self._sleep = sleep
        self._openers: dict[bool, urllib.request.OpenerDirector] = {}

    def _opener(self, url: str) -> urllib.request.OpenerDirector:
        loopback = is_loopback_host(urllib.parse.urlsplit(url).hostname)
        if loopback not in self._openers:
            handlers: list[Any] = [_NoRedirect, *([urllib.request.ProxyHandler({})] if loopback else [])]
            self._openers[loopback] = urllib.request.build_opener(*handlers)
        return self._openers[loopback]

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json_body: Any = None,
        form: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
    ) -> HttpResponse:
        secure_base_url(url)
        target = f"{url}?{urllib.parse.urlencode(params, doseq=True)}" if params else url
        merged = {"Accept": "application/json", "User-Agent": "mcpdr/0.1", **(headers or {})}
        body = None
        if json_body is not None:
            body = json.dumps(json_body).encode()
            merged["Content-Type"] = "application/json"
        elif form is not None:
            body = urllib.parse.urlencode(form).encode()
            merged["Content-Type"] = "application/x-www-form-urlencoded"
        for attempt in range(self._max_retries + 1):
            response = self._send(method, target, merged, body)
            if response.status not in RETRYABLE or attempt == self._max_retries:
                return response
            self._sleep(self._retry_delay(response, attempt))
        raise AssertionError("unreachable")

    @staticmethod
    def _retry_delay(response: HttpResponse, attempt: int) -> float:
        header = response.headers.get("Retry-After", "")
        return min(30.0, float(header)) if header.isdigit() else min(8.0, 0.5 * 2**attempt)

    def _send(self, method: str, url: str, headers: Mapping[str, str], body: bytes | None) -> HttpResponse:
        request = urllib.request.Request(url, data=body, headers=dict(headers), method=method)
        try:
            with self._opener(url).open(request, timeout=self._timeout) as response:
                data = response.read(MAX_RESPONSE_BYTES + 1)
                if len(data) > MAX_RESPONSE_BYTES:
                    raise ConnectorError("the API response is too large")
                return HttpResponse(response.status, response.headers, data)
        except urllib.error.HTTPError as error:
            with error:
                return HttpResponse(error.code, error.headers, error.read(65_536))
        except (urllib.error.URLError, OSError, ValueError) as error:
            host = urllib.parse.urlsplit(url).hostname
            reason = getattr(error, "reason", None) or type(error).__name__
            raise ConnectorError(f"could not reach {host}: {reason}") from None


class SIEMConnector(ABC):
    name: str = ""
    display_name: str = ""

    @abstractmethod
    def test_connection(self) -> tuple[bool, str]: ...

    @abstractmethod
    def build_queries(self, days: int, harness_processes: list[str]) -> dict[str, str]: ...

    @abstractmethod
    def scout_processes(
        self, days: int, harness_processes: list[str]
    ) -> tuple[list[HostRecord], list[ProcessObservation]]: ...

    @abstractmethod
    def scout_listeners(self, days: int) -> tuple[list[HostRecord], list[CandidateEndpoint]]: ...

    @abstractmethod
    def scout_dns(self, days: int) -> tuple[list[HostRecord], list[CandidateEndpoint]]: ...


class EndpointCollector(ABC):
    @abstractmethod
    def collect_host_configs(
        self, host: HostRecord, harnesses: list[dict[str, Any]]
    ) -> list[tuple[str, str, str, str]]: ...


class QueryConnector(SIEMConnector):
    fields: Mapping[str, FieldMap] = {}

    def __init__(
        self,
        config: Mapping[str, Any],
        credentials: Credentials,
        http: HttpClient | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = dict(config)
        self.credentials = credentials
        self.http = http or HttpClient()
        self._sleep = sleep

    @abstractmethod
    def run_query(self, kind: str, query: str, days: int) -> list[Row]: ...

    def credential(self, key: str) -> str:
        value = self.credentials.get(key)
        if not value:
            raise ConnectorError(f"missing credential {key}; run `mcpdr setup` or set MCPDR_{key.upper()}")
        return value

    def setting(self, key: str) -> str:
        value = str(self.config.get(key) or "")
        if not value:
            raise ConnectorError(f"missing setting {self.name}.{key}; run `mcpdr setup`")
        return value

    def resolve_hosts(self, hosts: dict[str, HostRecord]) -> dict[str, HostRecord]:
        return hosts

    def _rows(self, kind: str, days: int, harness_processes: list[str]) -> list[Row]:
        query = self.build_queries(days, harness_processes)[kind]
        return [self._normalize(kind, row) for row in self.run_query(kind, query, days)]

    def _normalize(self, kind: str, row: Row) -> Row:
        normalized: Row = {}
        for target, candidates in self.fields[kind].items():
            value = next((row[name] for name in candidates if row.get(name) not in (None, "")), None)
            normalized[target] = value[0] if isinstance(value, list) and value else value
        return normalized

    def _hosts_from(self, rows: Iterable[Row]) -> dict[str, HostRecord]:
        hosts: dict[str, HostRecord] = {}
        for row in rows:
            host_id = _text(row.get("host_id")) or _text(row.get("hostname"))
            if not host_id:
                continue
            host = hosts.setdefault(
                host_id,
                HostRecord(host_id, _text(row.get("hostname")) or host_id, normalize_platform(row.get("platform")), sources=["siem"]),
            )
            for value, target in ((row.get("ip"), host.ips), (row.get("user"), host.users)):
                if value and _text(value) not in target:
                    target.append(_text(value))
        return self.resolve_hosts(hosts)

    def scout_processes(
        self, days: int, harness_processes: list[str]
    ) -> tuple[list[HostRecord], list[ProcessObservation]]:
        rows = self._rows("processes", days, harness_processes)
        hosts = self._hosts_from(rows)
        records = []
        for row in rows:
            host = hosts.get(_text(row.get("host_id")) or _text(row.get("hostname")))
            command_line = _text(row.get("command_line"))
            if host is None or not command_line:
                continue
            records.append(
                ProcessObservation(
                    host_id=host.host_id,
                    hostname=host.hostname,
                    user=_text(row.get("user")),
                    parent_process=_text(row.get("parent")),
                    image=_text(row.get("image")),
                    command_line=command_line,
                    match_reason=_text(row.get("match_reason")) or classify_command(command_line),
                    executions=to_int(row.get("executions")) or 1,
                    first_seen=to_iso(row.get("first_seen")),
                    last_seen=to_iso(row.get("last_seen")),
                )
            )
        return list(hosts.values()), records

    def scout_listeners(self, days: int) -> tuple[list[HostRecord], list[CandidateEndpoint]]:
        rows = self._rows("listeners", days, process_stems())
        hosts = self._hosts_from(rows)
        records = []
        for row in rows:
            host = hosts.get(_text(row.get("host_id")) or _text(row.get("hostname")))
            port = to_int(row.get("port"))
            address = listener_address(_text(row.get("address")), host)
            if not address or not port or not 0 < port < 65536:
                continue
            records.append(
                CandidateEndpoint(
                    url=None,
                    host=address,
                    port=port,
                    scheme="https" if port in (443, 8443) else "http",
                    source="siem_listener",
                    host_id=host.host_id if host else None,
                    process_name=_text(row.get("image")) or None,
                    command_line=_text(row.get("command_line")) or None,
                )
            )
        return list(hosts.values()), records

    def scout_dns(self, days: int) -> tuple[list[HostRecord], list[CandidateEndpoint]]:
        rows = self._rows("dns", days, process_stems())
        hosts = self._hosts_from(rows)
        records = []
        for row in rows:
            domain = _text(row.get("domain")).rstrip(".").lower()
            if not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+", domain):
                continue
            host = hosts.get(_text(row.get("host_id")) or _text(row.get("hostname")))
            records.append(
                CandidateEndpoint(
                    url=None,
                    host=domain,
                    port=443,
                    scheme="https",
                    source="siem_dns",
                    host_id=host.host_id if host else None,
                )
            )
        return list(hosts.values()), records


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def to_int(value: Any) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError, OverflowError):
        return None


def to_iso(value: Any) -> str | None:
    text = _text(value)
    if not text:
        return None
    if re.fullmatch(r"\d+(?:\.\d+)?(?:e\+?\d+)?", text, re.IGNORECASE):
        seconds = float(text)
        while seconds > 1e11:
            seconds /= 1000
        return datetime.fromtimestamp(seconds, timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return text


def normalize_platform(value: Any) -> str:
    text = _text(value).lower()
    if "win" in text and "darwin" not in text:
        return "windows"
    if any(word in text for word in ("mac", "darwin", "osx", "os x")):
        return "macos"
    if any(word in text for word in ("linux", "ubuntu", "debian", "centos", "redhat", "rhel", "suse")):
        return "linux"
    return "unknown"


def listener_address(address: str, host: HostRecord | None) -> str | None:
    literal = address.strip().strip("[]")
    literal = literal[7:] if literal.lower().startswith("::ffff:") else literal
    unspecified = literal in ("", "0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0")
    if unspecified:
        if host is None:
            return None
        return host.ips[0] if host.ips else host.hostname
    return None if is_loopback_host(literal) else literal


def classify_command(command_line: str) -> str:
    pattern = siem_patterns()["explicit_mcp_regex"]
    return "explicit_mcp" if re.search(pattern, command_line, re.IGNORECASE) else "ai_client_child"


def regex_escape(text: str) -> str:
    return re.sub(r"([.()+*?\[\]{}|^$\\])", r"\\\1", text)


def alternation(names: Iterable[str]) -> str:
    stems = {name.lower().removesuffix(".exe") for name in names}
    return "|".join(regex_escape(stem) for stem in sorted(stems))


def base_name_regex(names: Iterable[str]) -> str:
    return rf"^({alternation(names)})(\.exe)?$"


def runtime_alternation(key: str) -> str:
    stems = sorted(set(siem_patterns()[key]) - {"python", "python3"})
    return "|".join(["python[0-9.]*", *(regex_escape(stem) for stem in stems)])


def quoted_list(names: Iterable[str]) -> str:
    return ", ".join(f'"{name}"' for name in sorted({name.lower() for name in names}))
