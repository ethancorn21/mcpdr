from __future__ import annotations

from mcpdr.core.rules import siem_patterns

from .base import ConnectorError, QueryConnector, Row, quoted_list, runtime_alternation, secure_base_url

RESULT_LIMIT = 10_000


class ElasticConnector(QueryConnector):
    name = "elastic"
    display_name = "Elastic"

    fields = {
        "processes": {
            "host_id": ("host.id",),
            "hostname": ("host.name",),
            "platform": ("host.os.type",),
            "user": ("user.name",),
            "parent": ("process.parent.name",),
            "image": ("process.name",),
            "command_line": ("process.command_line",),
            "match_reason": ("MatchReason",),
            "executions": ("Executions",),
            "first_seen": ("FirstSeen",),
            "last_seen": ("LastSeen",),
        },
        "listeners": {
            "host_id": ("host.id",),
            "hostname": ("host.name",),
            "platform": ("host.os.type",),
            "user": ("user.name",),
            "image": ("process.name",),
            "address": ("ListenAddress",),
            "port": ("ListenPort",),
        },
        "dns": {"host_id": ("host.id",), "hostname": ("host.name",), "domain": ("dns.question.name",)},
    }

    def _esql(self, query: str, context: str) -> list[Row]:
        response = self.http.request(
            "POST",
            f"{secure_base_url(self.setting('base_url'))}/_query",
            headers={"Authorization": f"ApiKey {self.credential('elastic_api_key')}"},
            params={"format": "json"},
            json_body={"query": query},
        ).require(context)
        payload = response.json() or {}
        columns = [column["name"] for column in payload.get("columns", [])]
        return [dict(zip(columns, values)) for values in payload.get("values", [])]

    def test_connection(self) -> tuple[bool, str]:
        try:
            self._esql("ROW ok = 1", "Elasticsearch")
        except ConnectorError as error:
            return False, str(error)
        return True, "Elasticsearch answered a test query"

    def build_queries(self, days: int, harness_processes: list[str]) -> dict[str, str]:
        explicit = siem_patterns()["explicit_mcp_lucene"]
        aggregate = "Executions = COUNT(*), FirstSeen = MIN(@timestamp), LastSeen = MAX(@timestamp)"
        processes = f'''FROM logs-endpoint.events.process-*
| WHERE @timestamp >= NOW() - {days} days AND event.type == "start"
| EVAL command = TO_LOWER(process.command_line), parent = TO_LOWER(process.parent.name), image = TO_LOWER(process.name)
| EVAL MatchReason = CASE(
    command RLIKE """{explicit}""", "explicit_mcp",
    parent IN ({quoted_list(harness_processes)}) AND image RLIKE """({runtime_alternation('runtimes')})(\\.exe)?""", "ai_client_child",
    NULL)
| WHERE MatchReason IS NOT NULL
| STATS {aggregate} BY host.id, host.name, host.os.type, user.name, process.parent.name, process.name, process.command_line, MatchReason
| LIMIT {RESULT_LIMIT}'''
        listeners = f'''FROM logs-endpoint.events.network-*
| WHERE @timestamp >= NOW() - {days} days
| WHERE network.direction IN ("ingress", "inbound", "incoming") OR event.action == "listen"
| EVAL ListenAddress = CASE(event.action == "listen", TO_STRING(source.ip), TO_STRING(destination.ip)),
    ListenPort = CASE(event.action == "listen", source.port, destination.port), image = TO_LOWER(process.name)
| WHERE ListenPort IS NOT NULL AND ListenAddress NOT IN ("127.0.0.1", "::1")
| WHERE image RLIKE """({runtime_alternation('listener_runtimes')})(\\.exe)?"""
| STATS {aggregate} BY host.id, host.name, host.os.type, user.name, process.name, ListenAddress, ListenPort
| LIMIT {RESULT_LIMIT}'''
        dns = f'''FROM logs-endpoint.events.network-*
| WHERE @timestamp >= NOW() - {days} days AND dns.question.name IS NOT NULL
| EVAL domain = TO_LOWER(dns.question.name)
| WHERE domain RLIKE """(.*\\.)?mcp\\..*""" OR domain LIKE "*modelcontextprotocol*"
| STATS {aggregate} BY host.id, host.name, dns.question.name
| LIMIT {RESULT_LIMIT}'''
        return {"processes": processes, "listeners": listeners, "dns": dns}

    def run_query(self, kind: str, query: str, days: int) -> list[Row]:
        return self._esql(query, f"Elasticsearch {kind} query")
