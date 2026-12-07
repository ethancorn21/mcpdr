from __future__ import annotations

from urllib.parse import quote

from mcpdr.core.rules import siem_patterns

from .base import ConnectorError, QueryConnector, Row, quoted_list, runtime_alternation, secure_base_url


class SentinelConnector(QueryConnector):
    name = "sentinel"
    display_name = "Microsoft Sentinel / Defender"

    fields = {
        "processes": {
            "host_id": ("DeviceId",),
            "hostname": ("DeviceName",),
            "platform": ("OSPlatform",),
            "user": ("AccountName",),
            "parent": ("InitiatingProcessFileName",),
            "image": ("FileName",),
            "command_line": ("ProcessCommandLine",),
            "match_reason": ("MatchReason",),
            "executions": ("Executions",),
            "first_seen": ("FirstSeen",),
            "last_seen": ("LastSeen",),
        },
        "listeners": {
            "host_id": ("DeviceId",),
            "hostname": ("DeviceName",),
            "user": ("InitiatingProcessAccountName",),
            "image": ("InitiatingProcessFileName",),
            "command_line": ("InitiatingProcessCommandLine",),
            "address": ("LocalIP",),
            "port": ("LocalPort",),
        },
        "dns": {"hostname": ("Computer",), "ip": ("ClientIP",), "domain": ("Name",)},
    }

    def _token(self) -> str:
        login = secure_base_url(str(self.config.get("login_url") or "https://login.microsoftonline.com"))
        response = self.http.request(
            "POST",
            f"{login}/{quote(self.setting('tenant_id'), safe='')}/oauth2/v2.0/token",
            form={
                "grant_type": "client_credentials",
                "client_id": self.credential("sentinel_client_id"),
                "client_secret": self.credential("sentinel_client_secret"),
                "scope": "https://api.loganalytics.io/.default",
            },
        ).require("Microsoft Entra sign-in")
        token = (response.json() or {}).get("access_token")
        if not token:
            raise ConnectorError("Microsoft Entra sign-in: no access token in the response")
        return str(token)

    def _query(self, query: str, days: int, context: str) -> list[Row]:
        base = secure_base_url(str(self.config.get("base_url") or "https://api.loganalytics.azure.com"))
        response = self.http.request(
            "POST",
            f"{base}/v1/workspaces/{quote(self.setting('workspace_id'), safe='')}/query",
            headers={"Authorization": f"Bearer {self._token()}"},
            json_body={"query": query, "timespan": f"P{days}D"},
        ).require(context)
        tables = (response.json() or {}).get("tables") or []
        if not tables:
            return []
        columns = [column["name"] for column in tables[0].get("columns", [])]
        return [dict(zip(columns, row)) for row in tables[0].get("rows", [])]

    def test_connection(self) -> tuple[bool, str]:
        try:
            self._query("print ok=1", 1, "Log Analytics")
        except ConnectorError as error:
            return False, str(error)
        return True, "Log Analytics workspace answered a test query"

    def build_queries(self, days: int, harness_processes: list[str]) -> dict[str, str]:
        explicit = siem_patterns()["explicit_mcp_regex"]
        processes = f"""let HarnessProcesses = dynamic([{quoted_list(harness_processes)}]);
DeviceProcessEvents
| where TimeGenerated > ago({days}d)
| extend MatchReason = case(
    ProcessCommandLine matches regex @"(?i){explicit}", "explicit_mcp",
    InitiatingProcessFileName in~ (HarnessProcesses) and FileName matches regex @"(?i)^({runtime_alternation('runtimes')})(\\.exe)?$", "ai_client_child",
    "")
| where isnotempty(MatchReason)
| summarize Executions = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by DeviceId, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine, MatchReason
| join kind=leftouter (DeviceInfo | where TimeGenerated > ago({days}d) | summarize arg_max(TimeGenerated, OSPlatform) by DeviceId | project DeviceId, OSPlatform) on DeviceId
| project-away DeviceId1"""
        listeners = f"""DeviceNetworkEvents
| where TimeGenerated > ago({days}d)
| where ActionType == "ListeningConnectionCreated"
| where isnotempty(LocalPort) and LocalIP !in ("127.0.0.1", "::1")
| where InitiatingProcessFileName matches regex @"(?i)^({runtime_alternation('listener_runtimes')})(\\.exe)?$"
| summarize Executions = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by DeviceId, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, LocalIP, LocalPort"""
        dns = f"""DnsEvents
| where TimeGenerated > ago({days}d)
| where Name matches regex @"(?i)(^|\\.)mcp\\." or Name contains "modelcontextprotocol"
| summarize Executions = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by Computer, ClientIP, Name"""
        return {"processes": processes, "listeners": listeners, "dns": dns}

    def run_query(self, kind: str, query: str, days: int) -> list[Row]:
        return self._query(query, days, f"Log Analytics {kind} query")
