from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from mcpdr.core.rules import siem_patterns

from .base import ConnectorError, QueryConnector, Row, base_name_regex, classify_command, runtime_alternation, secure_base_url

RESULT_LIMIT = 10_000


class ChronicleConnector(QueryConnector):
    name = "chronicle"
    display_name = "Google SecOps (Chronicle)"

    fields = {
        "processes": {
            "host_id": ("principal.assetId",),
            "hostname": ("principal.hostname",),
            "platform": ("principal.platform",),
            "ip": ("principal.ip",),
            "user": ("principal.user.userid",),
            "parent": ("principal.process.file.fullPath",),
            "image": ("target.process.file.fullPath",),
            "command_line": ("target.process.commandLine",),
            "match_reason": ("MatchReason",),
            "executions": ("Executions",),
            "first_seen": ("FirstSeen",),
            "last_seen": ("LastSeen",),
        },
        "listeners": {
            "host_id": ("target.assetId",),
            "hostname": ("target.hostname",),
            "user": ("target.user.userid",),
            "image": ("target.process.file.fullPath",),
            "command_line": ("target.process.commandLine",),
            "address": ("target.ip",),
            "port": ("target.port",),
        },
        "dns": {
            "host_id": ("principal.assetId",),
            "hostname": ("principal.hostname",),
            "ip": ("principal.ip",),
            "domain": ("network.dns.questions.name",),
        },
    }

    def _search(self, query: str, days: int, context: str, limit: int = RESULT_LIMIT) -> list[dict[str, Any]]:
        region = self.setting("region")
        base = secure_base_url(str(self.config.get("base_url") or f"https://{region}-chronicle.googleapis.com"))
        instance = "/".join(
            (
                "projects",
                quote(self.setting("project"), safe=""),
                "locations",
                quote(region, safe=""),
                "instances",
                quote(self.setting("instance"), safe=""),
            )
        )
        now = datetime.now(timezone.utc).replace(microsecond=0)
        stamps = [moment.strftime("%Y-%m-%dT%H:%M:%SZ") for moment in (now - timedelta(days=days), now)]
        response = self.http.request(
            "GET",
            f"{base}/v1alpha/{instance}:udmSearch",
            headers={"Authorization": f"Bearer {self.credential('chronicle_token')}"},
            params={
                "query": query,
                "timeRange.startTime": stamps[0],
                "timeRange.endTime": stamps[1],
                "limit": limit,
            },
        ).require(context)
        return list((response.json() or {}).get("events") or [])

    def test_connection(self) -> tuple[bool, str]:
        try:
            self._search('metadata.event_type = "NETWORK_DNS"', 1, "Google SecOps", limit=1)
        except ConnectorError as error:
            return False, str(error)
        return True, "UDM search answered a test query"

    def build_queries(self, days: int, harness_processes: list[str]) -> dict[str, str]:
        explicit = siem_patterns()["explicit_mcp_regex"]
        parents = base_name_regex(harness_processes).removeprefix("^")
        separator = r"(^|[\/\\])"
        processes = "\n".join(
            (
                'metadata.event_type = "PROCESS_LAUNCH" AND (',
                f"  target.process.command_line = /{explicit}/ nocase OR (",
                f"    principal.process.file.full_path = /{separator}{parents}/ nocase AND",
                rf"    target.process.file.full_path = /{separator}({runtime_alternation('runtimes')})(\.exe)?$/ nocase",
                "  )",
                ")",
            )
        )
        listeners = "\n".join(
            (
                'metadata.event_type = "NETWORK_CONNECTION" AND',
                'network.direction = "INBOUND" AND target.port > 0 AND',
                r'NOT target.ip = "127.0.0.1" AND NOT target.ip = "::1" AND',
                rf"target.process.file.full_path = /{separator}({runtime_alternation('listener_runtimes')})(\.exe)?$/ nocase",
            )
        )
        dns = "\n".join(
            (
                'metadata.event_type = "NETWORK_DNS" AND (',
                r"  network.dns.questions.name = /(^|\.)mcp\./ nocase OR",
                "  network.dns.questions.name = /modelcontextprotocol/ nocase",
                ")",
            )
        )
        return {"processes": processes, "listeners": listeners, "dns": dns}

    def run_query(self, kind: str, query: str, days: int) -> list[Row]:
        wanted = {name for names in self.fields[kind].values() for name in names}
        grouped: dict[tuple[str, ...], Row] = {}
        for event in self._search(query, days, f"Google SecOps {kind} query"):
            udm = event.get("udm") or event
            row = {name: _dig(udm, name.split(".")) for name in wanted if "." in name}
            stamp = _dig(udm, ["metadata", "eventTimestamp"])
            if kind == "processes":
                row["MatchReason"] = classify_command(str(row.get("target.process.commandLine") or ""))
            key = tuple(str(row[name]) for name in sorted(row))
            current = grouped.setdefault(key, {**row, "Executions": 0, "FirstSeen": stamp, "LastSeen": stamp})
            current["Executions"] += 1
            if stamp:
                current["FirstSeen"] = min(current["FirstSeen"] or stamp, stamp)
                current["LastSeen"] = max(current["LastSeen"] or stamp, stamp)
        return list(grouped.values())


def _dig(node: Any, parts: list[str]) -> Any:
    for part in parts:
        if isinstance(node, list):
            node = node[0] if node else None
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node
