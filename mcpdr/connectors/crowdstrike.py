from __future__ import annotations

import re
import time
from typing import Any, Callable, Mapping
from urllib.parse import quote

from mcpdr.core.harnesses import SYSTEM_PROFILES, USER_ROOTS, config_paths, home_for_user
from mcpdr.core.rules import siem_patterns
from mcpdr.core.schema import HostRecord

from .base import (
    ConnectorError,
    Credentials,
    EndpointCollector,
    HttpClient,
    HttpResponse,
    QueryConnector,
    Row,
    base_name_regex,
    normalize_platform,
    runtime_alternation,
    secure_base_url,
)

REGIONS = {
    "us-1": "https://api.crowdstrike.com",
    "us-2": "https://api.us-2.crowdstrike.com",
    "eu-1": "https://api.eu-1.crowdstrike.com",
    "us-gov-1": "https://api.laggar.gcw.crowdstrike.com",
}

READ_ONLY_COMMANDS = frozenset(("ls", "cat"))
HOST_BATCH = 500
MAX_USERS_PER_HOST = 20
MAX_READ_FAILURES = 5
RTR_TIMEOUT = {"timeout": 30}

_SAFE_USER = re.compile(r"[\w.@+\-][\w .@+\-]{0,63}")
_SAFE_PATH = re.compile(r"[^\"'`\r\n;&|<>*?]+")


class CrowdStrikeConnector(QueryConnector, EndpointCollector):
    name = "crowdstrike"
    display_name = "CrowdStrike Falcon"

    fields = {
        "processes": {
            "host_id": ("aid",),
            "hostname": ("ComputerName",),
            "user": ("UserName",),
            "parent": ("ParentBaseFileName",),
            "image": ("ImageFileName",),
            "command_line": ("CommandLine",),
            "match_reason": ("MatchReason",),
            "executions": ("Executions",),
            "first_seen": ("FirstSeen",),
            "last_seen": ("LastSeen",),
        },
        "listeners": {
            "host_id": ("aid",),
            "hostname": ("ComputerName",),
            "user": ("UserName",),
            "image": ("ImageFileName",),
            "command_line": ("CommandLine",),
            "address": ("ListenAddress", "LocalAddressIP4", "LocalAddressIP6"),
            "port": ("LocalPort",),
        },
        "dns": {"host_id": ("aid",), "hostname": ("ComputerName",), "domain": ("DomainName",)},
    }

    def __init__(
        self,
        config: Mapping[str, Any],
        credentials: Credentials,
        http: HttpClient | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        poll_timeout: float = 120.0,
        host_timeout: float = 180.0,
    ) -> None:
        super().__init__(config, credentials, http, sleep)
        self._base = secure_base_url(str(config.get("base_url") or REGIONS["us-1"]))
        self._repository = str(config.get("repository") or "search-all")
        self._clock = clock
        self._poll_timeout = poll_timeout
        self._host_timeout = host_timeout
        self._token: str | None = None
        self._token_expiry = 0.0

    def _authenticate(self) -> str:
        if self._token and self._clock() < self._token_expiry:
            return self._token
        response = self.http.request(
            "POST",
            f"{self._base}/oauth2/token",
            form={
                "client_id": self.credential("cs_client_id"),
                "client_secret": self.credential("cs_client_secret"),
            },
        ).require("Falcon OAuth2")
        payload = response.json() or {}
        token = payload.get("access_token")
        if not token:
            raise ConnectorError("Falcon OAuth2: no access token in the response")
        self._token = str(token)
        self._token_expiry = self._clock() + max(0, int(payload.get("expires_in", 1799)) - 60)
        return self._token

    def _call(self, method: str, path: str, context: str, **options: Any) -> HttpResponse:
        url = f"{self._base}{path}"
        response = self.http.request(method, url, headers={"Authorization": f"Bearer {self._authenticate()}"}, **options)
        if response.status == 401:
            self._token = None
            response = self.http.request(
                method, url, headers={"Authorization": f"Bearer {self._authenticate()}"}, **options
            )
        return response.require(context)

    def test_connection(self) -> tuple[bool, str]:
        try:
            self._authenticate()
        except ConnectorError as error:
            return False, str(error)
        return True, f"authenticated to {self._base}"

    def build_queries(self, days: int, harness_processes: list[str]) -> dict[str, str]:
        patterns = siem_patterns()
        parents = base_name_regex(harness_processes)
        runtimes = runtime_alternation("runtimes")
        listeners = runtime_alternation("listener_runtimes")
        aggregate = "function=[count(as=Executions), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen)], limit=max"
        processes = "\n".join(
            (
                "#event_simpleName=ProcessRollup2",
                "| case {",
                f"    CommandLine=/{patterns['explicit_mcp_regex']}/i",
                '      | MatchReason := "explicit_mcp";',
                f"    ParentBaseFileName=/{parents}/i",
                rf"      | ImageFileName=/(^|[\/\\])({runtimes})(\.exe)?$/i",
                '      | MatchReason := "ai_client_child";',
                "  }",
                "| groupBy([aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, CommandLine, MatchReason],",
                f"    {aggregate})",
            )
        )
        listening = "\n".join(
            (
                "#event_simpleName=ProcessRollup2",
                rf"| ImageFileName=/(^|[\/\\])({listeners})(\.exe)?$/i",
                "| join(query={",
                "    #event_simpleName=/^NetworkListenIP[46]$/ LocalPort=*",
                "    | case {",
                '        #event_simpleName=NetworkListenIP4 LocalAddressIP4!="127.0.0.1" | ListenAddress := LocalAddressIP4;',
                '        #event_simpleName=NetworkListenIP6 LocalAddressIP6!="::1" LocalAddressIP6!="0:0:0:0:0:0:0:1"',
                "          | ListenAddress := LocalAddressIP6;",
                "      }",
                "  }, field=[aid, TargetProcessId], key=[aid, ContextProcessId], include=[ListenAddress, LocalPort], max=50)",
                "| groupBy([aid, ComputerName, UserName, ImageFileName, CommandLine, ListenAddress, LocalPort],",
                f"    {aggregate})",
            )
        )
        dns = "\n".join(
            (
                "#event_simpleName=DnsRequest",
                r"| DomainName=/(^|\.)mcp\./i OR DomainName=/modelcontextprotocol/i",
                "| groupBy([aid, ComputerName, DomainName],",
                f"    {aggregate})",
            )
        )
        return {"processes": processes, "listeners": listening, "dns": dns}

    def run_query(self, kind: str, query: str, days: int) -> list[Row]:
        root = f"/humio/api/v1/repositories/{quote(self._repository, safe='')}/queryjobs"
        body = {"queryString": query, "start": f"{days}d", "end": "now", "isLive": False}
        created = self._call("POST", root, f"NGSIEM {kind} query", json_body=body).json() or {}
        job_id = created.get("id")
        if not job_id:
            raise ConnectorError(f"NGSIEM {kind} query: no job id in the response")
        job = f"{root}/{quote(str(job_id), safe='')}"
        deadline = self._clock() + self._poll_timeout
        delay = 0.5
        try:
            while True:
                status = self._call("GET", job, f"NGSIEM {kind} poll").json() or {}
                if status.get("cancelled"):
                    raise ConnectorError(f"NGSIEM {kind} query was cancelled")
                if status.get("done"):
                    return list(status.get("events") or [])
                if self._clock() + delay > deadline:
                    raise ConnectorError(f"NGSIEM {kind} query did not finish in {self._poll_timeout:.0f}s")
                self._sleep(delay)
                delay = min(2.0, delay * 2)
        finally:
            try:
                self._call("DELETE", job, f"NGSIEM {kind} cleanup")
            except ConnectorError:
                pass

    def resolve_hosts(self, hosts: dict[str, HostRecord]) -> dict[str, HostRecord]:
        ids = sorted(hosts)
        for start in range(0, len(ids), HOST_BATCH):
            try:
                devices = self._devices(ids[start : start + HOST_BATCH])
            except ConnectorError:
                continue
            for device in devices:
                host = hosts.get(str(device.get("device_id", "")))
                if host is None:
                    continue
                host.hostname = device.get("hostname") or host.hostname
                host.platform = normalize_platform(device.get("platform_name"))
                address = device.get("local_ip")
                if address and address not in host.ips:
                    host.ips.insert(0, address)
        return hosts

    def _devices(self, ids: list[str]) -> list[dict[str, Any]]:
        payload = self._call("POST", "/devices/entities/devices/v2", "Falcon Hosts", json_body={"ids": ids}).json()
        return list((payload or {}).get("resources") or [])

    def find_host(self, hostname: str) -> HostRecord:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,255}", hostname):
            raise ConnectorError(f"invalid hostname {hostname!r}")
        payload = self._call(
            "GET", "/devices/queries/devices/v1", "Falcon host search", params={"filter": f"hostname:'{hostname}'"}
        ).json()
        ids = (payload or {}).get("resources") or []
        if len(ids) != 1:
            raise ConnectorError(f"{len(ids)} Falcon hosts are named {hostname!r}; expected exactly one")
        host = HostRecord(str(ids[0]), hostname, "unknown", sources=["siem"])
        return self.resolve_hosts({host.host_id: host})[host.host_id]

    def collect_host_configs(
        self, host: HostRecord, harnesses: list[dict[str, Any]]
    ) -> list[tuple[str, str, str, str]]:
        if not self.config.get("rtr_enabled", True):
            raise ConnectorError("RTR collection is turned off in the mcpdr config")
        if host.platform not in USER_ROOTS:
            raise ConnectorError(f"cannot collect from {host.hostname}: unknown platform (does the API client have Hosts: READ?)")
        batch_id, session_id = self._open_session(host)
        deadline = self._clock() + self._host_timeout
        collected: list[tuple[str, str, str, str]] = []
        failures = 0
        try:
            users = parse_user_directories(self._read_only(batch_id, host, "ls", USER_ROOTS[host.platform]))
            if host.platform == "linux":
                users.append("root")
            for user in users[:MAX_USERS_PER_HOST]:
                home = home_for_user(host.platform, user)
                for harness in harnesses:
                    for path in config_paths(harness, host.platform, home):
                        if self._clock() > deadline:
                            return collected
                        try:
                            content = self._read_only(batch_id, host, "cat", path)
                        except ConnectorError:
                            failures += 1
                            if failures >= MAX_READ_FAILURES:
                                raise
                            continue
                        if content.strip():
                            collected.append((user, harness["id"], path, content))
        finally:
            self._close_session(session_id)
        return collected

    def _open_session(self, host: HostRecord) -> tuple[str, str]:
        payload = self._call(
            "POST",
            "/real-time-response/combined/batch-init-session/v1",
            "RTR session",
            params=RTR_TIMEOUT,
            json_body={"host_ids": [host.host_id], "queue_offline": False},
        ).json() or {}
        resource = (payload.get("resources") or {}).get(host.host_id) or {}
        batch_id, session_id = payload.get("batch_id"), resource.get("session_id")
        if not batch_id or not session_id:
            raise ConnectorError(f"RTR could not reach {host.hostname}; it may be offline")
        return str(batch_id), str(session_id)

    def _read_only(self, batch_id: str, host: HostRecord, command: str, path: str) -> str:
        if command not in READ_ONLY_COMMANDS:
            raise ConnectorError(f"refusing RTR command {command!r}; only ls and cat are allowed")
        if not _SAFE_PATH.fullmatch(path):
            raise ConnectorError("refusing an RTR path with unsafe characters")
        payload = self._call(
            "POST",
            "/real-time-response/combined/batch-command/v1",
            f"RTR {command}",
            params=RTR_TIMEOUT,
            json_body={
                "base_command": command,
                "batch_id": batch_id,
                "command_string": f'{command} "{path}"',
                "optional_hosts": [host.host_id],
                "persist_all": False,
            },
        ).json() or {}
        resources = (payload.get("combined") or {}).get("resources") or {}
        result = resources.get(host.host_id) or {}
        return str(result.get("stdout") or "")

    def _close_session(self, session_id: str) -> None:
        try:
            self._call(
                "DELETE",
                "/real-time-response/entities/sessions/v1",
                "RTR session close",
                params={"session_id": session_id},
            )
        except ConnectorError:
            pass


def parse_user_directories(listing: str) -> list[str]:
    names = []
    lines = [line.rstrip() for line in listing.splitlines() if line.strip()]
    tabular = any("<Directory>" in line for line in lines)
    long_format = any(re.match(r"d[rwxsStT-]{9}", line.strip()) for line in lines)
    for line in lines:
        text = line.strip()
        if tabular:
            before, marker, after = line.partition("<Directory>")
            if not marker:
                continue
            name = before.strip() or re.split(r"\s{2,}", after.strip())[-1]
        elif long_format:
            columns = text.split(None, 8)
            if not re.match(r"d[rwxsStT-]{9}", text) or len(columns) < 9:
                continue
            name = columns[8]
        else:
            name = text.rstrip("/\\")
        if name in (".", "..") or name.startswith(".") or name.lower() in SYSTEM_PROFILES:
            continue
        if _SAFE_USER.fullmatch(name) and name not in names:
            names.append(name)
    return names
