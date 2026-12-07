from __future__ import annotations

from typing import Iterable

from ..schema import AuditFinding, RunState
from . import summarize
from .text import plain

_MAX_CELL = 220


def _cell(value: object) -> str:
    text = plain(value)
    if len(text) > _MAX_CELL:
        text = text[: _MAX_CELL - 3] + "..."
    for raw, escaped in (("\\", "\\\\"), ("&", "&amp;"), ("<", "&lt;"), (">", "&gt;")):
        text = text.replace(raw, escaped)
    for char in "|`*_[]!":
        text = text.replace(char, f"\\{char}")
    return text or "-"


def _table(headers: tuple[str, ...], rows: Iterable[Iterable[object]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + " --- |" * len(headers)]
    lines.extend("| " + " | ".join(_cell(value) for value in row) + " |" for row in rows)
    return lines


def _headline(state: RunState) -> str:
    severities = summarize(state)["findings_by_severity"]
    if severities["critical"]:
        return f"{severities['critical']} critical findings need action now."
    if severities["high"]:
        return f"No critical findings. {severities['high']} high findings need review."
    if state.findings:
        return "No critical or high findings."
    return "No findings."


def render(state: RunState) -> str:
    summary = summarize(state)
    severities = summary["findings_by_severity"]
    lines = [
        "# MCPDR audit report",
        "",
        f"**{_headline(state)}**",
        "",
        f"Run {plain(state.run_id)}, updated {plain(state.updated_at)}, source: {plain(state.siem_provider or 'local')}",
        "",
        "## Summary",
        "",
        *_table(
            ("Hosts", "MCP servers", "Vibe-coded", "Unauthenticated endpoints", "Critical", "High", "Medium"),
            [
                (
                    summary["hosts"],
                    summary["mcp_servers"],
                    summary["vibe_coded_servers"],
                    summary["unauthenticated_endpoints"],
                    severities["critical"],
                    severities["high"],
                    severities["medium"],
                )
            ],
        ),
        "",
        "## Findings",
        "",
    ]
    findings = sorted(state.findings, key=AuditFinding.sort_key)
    if findings:
        lines += _table(
            ("Severity", "Rule", "Host", "User", "Client", "Server", "Finding", "Evidence"),
            (
                (
                    item.severity,
                    item.rule_id,
                    item.host,
                    item.user,
                    item.harness,
                    item.server_name,
                    item.title,
                    item.evidence,
                )
                for item in findings
            ),
        )
        lines += ["", "## Remediation", ""]
        lines += _table(
            ("Rule", "What to do"),
            dict.fromkeys((item.rule_id, item.remediation) for item in findings),
        )
    else:
        lines.append("None.")
    lines += ["", "## MCP server inventory", ""]
    servers = sorted(state.mcp_servers.values(), key=lambda item: (item.host or "", item.name, item.server_id))
    if servers:
        lines += _table(
            ("Host", "User", "Client", "Server", "Transport", "Auth", "Vibe-coded", "Tools", "Target"),
            (
                (
                    item.host,
                    item.user,
                    item.harness,
                    item.name,
                    item.transport,
                    item.auth_status,
                    "yes" if item.is_vibe_coded else "no",
                    len(item.tools) if item.tools else None,
                    item.url or " ".join([item.command or "", *item.args]),
                )
                for item in servers
            ),
        )
    else:
        lines.append("None.")
    return "\n".join(lines) + "\n"
