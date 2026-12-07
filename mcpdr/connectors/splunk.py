from __future__ import annotations

import time
from urllib.parse import quote

from mcpdr.core.rules import siem_patterns

from .base import ConnectorError, QueryConnector, Row, quoted_list, runtime_alternation, secure_base_url

POLL_TIMEOUT = 120.0


class SplunkConnector(QueryConnector):
    name = "splunk"
    display_name = "Splunk"

    fields = {
        "processes": {
            "hostname": ("dest",),
            "user": ("user",),
            "parent": ("parent_process_name",),
            "image": ("process_name",),
            "command_line": ("process",),
            "match_reason": ("MatchReason",),
            "executions": ("Executions",),
            "first_seen": ("FirstSeen",),
            "last_seen": ("LastSeen",),
        },
        "listeners": {
            "hostname": ("dest",),
            "user": ("user",),
            "image": ("app",),
            "address": ("dest_ip",),
            "port": ("dest_port",),
        },
        "dns": {"hostname": ("src",), "domain": ("query",)},
    }

    def _base(self) -> str:
        return secure_base_url(self.setting("base_url"))

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.credential('splunk_token')}"}

    def test_connection(self) -> tuple[bool, str]:
        try:
            self.http.request(
                "GET",
                f"{self._base()}/services/authentication/current-context",
                headers=self._headers(),
                params={"output_mode": "json"},
            ).require("Splunk sign-in")
        except ConnectorError as error:
            return False, str(error)
        return True, f"authenticated to {self._base()}"

    def build_queries(self, days: int, harness_processes: list[str]) -> dict[str, str]:
        explicit = siem_patterns()["explicit_mcp_regex"]
        harness = quoted_list(harness_processes)
        aggregate = "count as Executions min(_time) as FirstSeen max(_time) as LastSeen"
        processes = f"""| tstats summariesonly=false {aggregate} from datamodel=Endpoint.Processes
    where earliest=-{days}d latest=now (Processes.parent_process_name IN ({harness}) OR Processes.process="*mcp*" OR Processes.process="*modelcontextprotocol*" OR Processes.process="*--transport*")
    by Processes.dest Processes.user Processes.parent_process_name Processes.process_name Processes.process
| rename Processes.* as *
| eval MatchReason=case(match(process, "(?i){explicit}"), "explicit_mcp", in(lower(parent_process_name), {harness}) AND match(process_name, "(?i)^({runtime_alternation('runtimes')})(\\.exe)?$"), "ai_client_child")
| where isnotnull(MatchReason)"""
        listeners = f"""| tstats summariesonly=false {aggregate} from datamodel=Network_Traffic.All_Traffic
    where earliest=-{days}d latest=now All_Traffic.direction="inbound" NOT All_Traffic.dest_ip IN ("127.0.0.1", "::1")
    by All_Traffic.dest All_Traffic.dest_ip All_Traffic.dest_port All_Traffic.app All_Traffic.user
| rename All_Traffic.* as *
| where match(app, "(?i)(^|[/\\\\\\\\])({runtime_alternation('listener_runtimes')})(\\.exe)?$")"""
        dns = f"""| tstats summariesonly=false {aggregate} from datamodel=Network_Resolution.DNS
    where earliest=-{days}d latest=now (DNS.query="*mcp.*" OR DNS.query="*modelcontextprotocol*")
    by DNS.src DNS.query
| rename DNS.* as *
| where match(query, "(?i)(^|\\.)mcp\\.|modelcontextprotocol")"""
        return {"processes": processes, "listeners": listeners, "dns": dns}

    def run_query(self, kind: str, query: str, days: int) -> list[Row]:
        base, headers = self._base(), self._headers()
        created = self.http.request(
            "POST",
            f"{base}/services/search/jobs",
            headers=headers,
            form={
                "search": query,
                "earliest_time": f"-{days}d",
                "latest_time": "now",
                "exec_mode": "normal",
                "output_mode": "json",
            },
        ).require(f"Splunk {kind} search")
        sid = (created.json() or {}).get("sid")
        if not sid:
            raise ConnectorError(f"Splunk {kind} search: no search id in the response")
        job = f"{base}/services/search/jobs/{quote(str(sid), safe='')}"
        results = f"{base}/services/search/v2/jobs/{quote(str(sid), safe='')}/results"
        deadline = time.monotonic() + POLL_TIMEOUT
        delay = 0.5
        try:
            while True:
                status = self.http.request("GET", job, headers=headers, params={"output_mode": "json"})
                entries = (status.require(f"Splunk {kind} poll").json() or {}).get("entry") or [{}]
                content = entries[0].get("content") or {}
                if content.get("dispatchState") == "FAILED":
                    raise ConnectorError(f"Splunk {kind} search failed")
                if content.get("isDone"):
                    break
                if time.monotonic() > deadline:
                    raise ConnectorError(f"Splunk {kind} search did not finish in {POLL_TIMEOUT:.0f}s")
                self._sleep(delay)
                delay = min(2.0, delay * 2)
            response = self.http.request("GET", results, headers=headers, params={"output_mode": "json", "count": 0})
            return list((response.require(f"Splunk {kind} results").json() or {}).get("results") or [])
        finally:
            try:
                self.http.request("DELETE", job, headers=headers)
            except ConnectorError:
                pass
