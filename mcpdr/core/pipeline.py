from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Protocol

from .auditor.engine import audit
from .auditor.secrets import process_secret_findings, secret_findings
from .cmdline import effective_tokens, local_script, split_command_line
from .harnesses import all_process_names, get_harness, load_harnesses
from .parsers.mcp_config import ConfigParseError, parse_config
from .prober import Prober, ProbeResult
from .schema import (
    CandidateEndpoint,
    HostRecord,
    MCPServerRecord,
    ProcessObservation,
    RunState,
    stable_id,
)

Log = Callable[[str], None]
ConfigTuple = tuple[str, str, str, str]

_MCP_WORD = re.compile(r"(?:@[\w.-]+/)?[\w.-]*mcp[\w.-]*|@modelcontextprotocol/[\w.-]+", re.IGNORECASE)


class ScoutSource(Protocol):
    name: str

    def scout_processes(
        self, days: int, harness_processes: list[str]
    ) -> tuple[list[HostRecord], list[ProcessObservation]]: ...

    def scout_listeners(self, days: int) -> tuple[list[HostRecord], list[CandidateEndpoint]]: ...

    def scout_dns(self, days: int) -> tuple[list[HostRecord], list[CandidateEndpoint]]: ...


class ConfigSource(Protocol):
    def collect_host_configs(self, host: HostRecord, harnesses: list[dict[str, Any]]) -> list[ConfigTuple]: ...


@dataclass
class StageReport:
    warnings: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)


class StageFailed(RuntimeError):
    pass


def _silent(_: str) -> None:
    return None


def ingest_processes(state: RunState, processes: Iterable[ProcessObservation]) -> None:
    observed = list(processes)
    state.add_findings(finding for process in observed for finding in process_secret_findings(process))
    state.add_processes(observed)


def run_scout(state: RunState, connector: ScoutSource, days: int, log: Log = _silent) -> StageReport:
    report = StageReport()
    failures = []

    def attempt(label: str, query: Callable[[], tuple[list[HostRecord], list[Any]]]) -> list[Any]:
        log(f"scout: running {connector.name} {label} query")
        try:
            hosts, records = query()
        except (RuntimeError, OSError, ValueError) as error:
            failures.append(label)
            report.warnings.append(f"{label} query failed: {error}")
            return []
        for host in hosts:
            state.add_host(host)
        report.counts[label] = len(records)
        return records

    ingest_processes(
        state, attempt("processes", lambda: connector.scout_processes(days, all_process_names()))
    )
    for label, query in (("listeners", connector.scout_listeners), ("dns", connector.scout_dns)):
        for endpoint in attempt(label, lambda: query(days)):
            state.add_endpoint(endpoint)
    if len(failures) == 3:
        raise StageFailed("; ".join(report.warnings))
    state.siem_provider = connector.name
    state.touch()
    return report


def shortlist_hosts(state: RunState, max_hosts: int) -> list[HostRecord]:
    score: dict[str, int] = {}
    for process in state.processes:
        score[process.host_id] = score.get(process.host_id, 0) + (3 if process.match_reason == "explicit_mcp" else 2)
    for endpoint in state.candidate_endpoints:
        if endpoint.host_id:
            score[endpoint.host_id] = score.get(endpoint.host_id, 0) + 1
    ranked = sorted((-points, host_id) for host_id, points in score.items() if host_id in state.hosts)
    return [state.hosts[host_id] for _, host_id in ranked[:max_hosts]]


def ingest_config(
    state: RunState, host: HostRecord, user: str, harness_id: str, path: str, raw: str, source: str
) -> int:
    parsed = parse_config(
        raw, get_harness(harness_id), host.hostname, user, path, host_id=host.host_id, source=source
    )
    for server in parsed.servers:
        state.add_server(server)
    for endpoint in parsed.endpoints:
        state.add_endpoint(endpoint)
    state.add_findings(secret_findings(parsed.secrets))
    return len(parsed.servers)


def collect_host(
    state: RunState,
    host: HostRecord,
    configs: Iterable[ConfigTuple],
    source: str,
    report: StageReport,
) -> None:
    for user, harness_id, path, raw in configs:
        report.counts["configs"] = report.counts.get("configs", 0) + 1
        try:
            found = ingest_config(state, host, user, harness_id, path, raw, source)
        except ConfigParseError as error:
            report.warnings.append(f"{host.hostname}: {path}: {error}")
            continue
        report.counts["servers"] = report.counts.get("servers", 0) + found
        if user and user not in state.hosts[host.host_id].users:
            state.hosts[host.host_id].users.append(user)


def run_collect(
    state: RunState,
    collector: ConfigSource,
    hosts: Iterable[HostRecord],
    source: str,
    log: Log = _silent,
) -> StageReport:
    report = StageReport(counts={"hosts": 0, "configs": 0, "servers": 0})
    tag = "local" if source == "local_config" else "rtr"
    for host in hosts:
        log(f"collect: reading MCP configs on {host.hostname}")
        stored = state.add_host(host)
        try:
            configs = collector.collect_host_configs(stored, load_harnesses())
        except (RuntimeError, OSError, ValueError) as error:
            report.warnings.append(f"{host.hostname}: {error}")
            continue
        if tag not in stored.sources:
            stored.sources.append(tag)
        report.counts["hosts"] += 1
        collect_host(state, stored, configs, source, report)
    state.touch()
    return report


def apply_probe_result(state: RunState, result: ProbeResult) -> None:
    server = result.server
    if server is None:
        return
    matches = [
        known
        for known in state.mcp_servers.values()
        if known.source != "active_probe"
        and result.endpoint.url
        and known.raw_metadata.get("probe_url") == result.endpoint.url
    ]
    if not matches:
        server.host = state.hostname_for(server.host_id) or server.host
        state.add_server(server)
        return
    for known in matches:
        known.auth_status = server.auth_status
        known.protocol_version = server.protocol_version
        known.server_info = server.server_info
        known.tools = server.tools
        state.add_server(known)


def run_probe(state: RunState, prober: Prober, log: Log = _silent) -> StageReport:
    report = StageReport()
    log(f"probe: {len(state.candidate_endpoints)} candidate endpoints at {prober.settings.rate:g} requests/s")
    for result in prober.probe_all(state.candidate_endpoints):
        report.counts[result.outcome] = report.counts.get(result.outcome, 0) + 1
        apply_probe_result(state, result)
    state.touch()
    return report


def _server_name(tokens: list[str]) -> str | None:
    for token in tokens[1:] + tokens[:1]:
        match = None if token.startswith("-") else _MCP_WORD.search(token.rsplit("\\", 1)[-1])
        if match:
            return match.group(0) if len(match.group(0)) > 4 else token
    return None


def promote_processes(state: RunState) -> None:
    for server_id in [key for key, server in state.mcp_servers.items() if server.source == "siem_process"]:
        del state.mcp_servers[server_id]
    configured: dict[str | None, list[str]] = {}
    for server in state.mcp_servers.values():
        if server.command:
            configured.setdefault(server.host_id, []).append(" ".join([server.command, *server.args]))
    for process in state.processes:
        if process.match_reason != "explicit_mcp":
            continue
        tokens = split_command_line(process.command_line)
        name = _server_name(tokens)
        if name is None or any(name in text for text in configured.get(process.host_id, [])):
            continue
        effective = effective_tokens(tokens[0], tokens[1:])
        state.add_server(
            MCPServerRecord(
                server_id=stable_id(process.host_id, process.user, "siem_process", process.command_line),
                name=name,
                transport="stdio" if "--transport" not in tokens else "unknown",
                source="siem_process",
                host=process.hostname,
                host_id=process.host_id,
                user=process.user,
                command=effective[0] if effective else tokens[0],
                args=effective[1:],
                is_vibe_coded=local_script(effective) is not None,
                raw_metadata={"parent_process": process.parent_process, "executions": process.executions},
            )
        )


def run_audit(state: RunState) -> RunState:
    promote_processes(state)
    audit(state)
    state.touch()
    return state
