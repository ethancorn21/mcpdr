from __future__ import annotations

from collections import Counter
from typing import Any

from ..schema import SEVERITY_ORDER, RunState


def summarize(state: RunState) -> dict[str, Any]:
    servers = list(state.mcp_servers.values())
    severities = Counter(finding.severity for finding in state.findings)
    unauthenticated = {
        server.raw_metadata.get("probe_url") or server.url or server.server_id
        for server in servers
        if server.auth_status == "unauthenticated"
    }
    return {
        "hosts": len(state.hosts),
        "processes": len(state.processes),
        "candidate_endpoints": len(state.candidate_endpoints),
        "mcp_servers": len(servers),
        "vibe_coded_servers": sum(server.is_vibe_coded for server in servers),
        "unauthenticated_endpoints": len(unauthenticated),
        "findings": len(state.findings),
        "findings_by_severity": {name.lower(): severities.get(name, 0) for name in SEVERITY_ORDER},
    }
