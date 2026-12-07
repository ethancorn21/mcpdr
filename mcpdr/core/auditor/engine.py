from __future__ import annotations

from ..schema import AuditFinding, RunState
from .posture import audit_endpoints, audit_processes, audit_server_posture
from .tools import audit_tools

INGEST_TIME_RULES = frozenset(("MCP-003",))


def evaluate(state: RunState) -> list[AuditFinding]:
    servers = [state.mcp_servers[key] for key in sorted(state.mcp_servers)]
    findings: list[AuditFinding] = []
    for server in servers:
        findings.extend(audit_server_posture(server))
    findings.extend(audit_endpoints(servers))
    findings.extend(audit_tools(servers))
    findings.extend(audit_processes(state.processes, servers))
    return sorted(findings, key=AuditFinding.sort_key)


def audit(state: RunState) -> list[AuditFinding]:
    state.findings = [finding for finding in state.findings if finding.rule_id in INGEST_TIME_RULES]
    state.add_findings(evaluate(state))
    return state.findings
