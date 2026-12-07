from __future__ import annotations

import csv
import io
from typing import Iterable

from ..schema import AuditFinding, RunState
from .text import plain

FINDING_COLUMNS = (
    "severity",
    "rule_id",
    "category",
    "host",
    "user",
    "harness",
    "server_name",
    "title",
    "evidence",
    "remediation",
)

INVENTORY_COLUMNS = (
    "host",
    "user",
    "harness",
    "server_name",
    "transport",
    "auth_status",
    "vibe_coded",
    "command",
    "args",
    "url",
    "env_keys",
    "tools",
    "risk_tags",
    "source",
    "config_path",
)


def _cell(value: object) -> str:
    text = plain(value)
    return f"'{text}" if text.startswith(("=", "+", "-", "@")) else text


def _render(columns: tuple[str, ...], rows: Iterable[list[object]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(columns)
    writer.writerows([_cell(value) for value in row] for row in rows)
    return buffer.getvalue()


def render_findings(state: RunState) -> str:
    ordered = sorted(state.findings, key=AuditFinding.sort_key)
    return _render(FINDING_COLUMNS, ([getattr(finding, column) for column in FINDING_COLUMNS] for finding in ordered))


def render_inventory(state: RunState) -> str:
    rows = []
    for server in sorted(state.mcp_servers.values(), key=lambda item: (item.host or "", item.name, item.server_id)):
        tags = sorted({tag for tool in server.tools for tag in tool.risk_tags})
        rows.append(
            [
                server.host,
                server.user,
                server.harness,
                server.name,
                server.transport,
                server.auth_status,
                "yes" if server.is_vibe_coded else "no",
                server.command,
                " ".join(server.args),
                server.url,
                " ".join(server.env_keys),
                " ".join(tool.name for tool in server.tools),
                " ".join(tags),
                server.source,
                server.config_path,
            ]
        )
    return _render(INVENTORY_COLUMNS, rows)
