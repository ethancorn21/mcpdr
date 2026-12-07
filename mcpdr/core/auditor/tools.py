from __future__ import annotations

import json
import re
import unicodedata
from typing import Any, Iterable, Iterator

from ..rules import high_risk_tags, poisoning_patterns, risky_flags, tool_risk_patterns
from ..schema import AuditFinding, MCPServerRecord, MCPToolRecord
from .findings import make_finding
from .posture import endpoint_location, server_tokens

_MAX_TEXT = 65_536
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SEPARATORS = re.compile(r"[_\-./:\s]+")
_INVISIBLE = re.compile("[​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]")


def _words(text: str) -> str:
    return _SEPARATORS.sub(" ", _CAMEL.sub(" ", text)).strip()


def _schema_names(schema: Any, depth: int = 0) -> Iterator[str]:
    if depth > 6 or not isinstance(schema, dict):
        return
    properties = schema.get("properties")
    if isinstance(properties, dict):
        for name, child in properties.items():
            yield str(name)
            yield from _schema_names(child, depth + 1)


def tag_tool(tool: MCPToolRecord) -> list[str]:
    name = _words(tool.name)
    names = " ".join(_words(item) for item in _schema_names(tool.input_schema))
    everything = " . ".join((name, _words(tool.description), names))[:_MAX_TEXT]
    tags = [
        pattern.label
        for pattern in tool_risk_patterns()
        if pattern.regex.search(name if pattern.scope == "name" else everything)
    ]
    return sorted(set(tags))


def tag_tools(tools: Iterable[MCPToolRecord]) -> None:
    for tool in tools:
        tool.risk_tags = tag_tool(tool)


def poisoning_indicators(tool: MCPToolRecord) -> list[tuple[str, str]]:
    raw = f"{tool.name}\n{tool.description}\n{json.dumps(tool.input_schema, ensure_ascii=False, default=str)}"[:_MAX_TEXT]
    indicators = []
    if _INVISIBLE.search(raw):
        indicators.append(("invisible characters", "hidden Unicode control or tag characters"))
    text = re.sub(r"\s+", " ", _INVISIBLE.sub("", unicodedata.normalize("NFKC", raw)))
    for pattern in poisoning_patterns():
        match = pattern.regex.search(text)
        if match:
            end = min(len(text), match.end() + 80)
            indicators.append((pattern.label, text[match.start() : end].strip()))
    return indicators


def _context(server: MCPServerRecord) -> dict[str, str | None]:
    return {"host": server.host, "user": server.user, "harness": server.harness, "server_name": server.name}


def _flag_reasons(server: MCPServerRecord) -> list[str]:
    reasons = sorted({token.partition("=")[0] for token in server_tokens(server)} & risky_flags())
    if "*" in server.raw_metadata.get("auto_approve", []):
        reasons.append("every tool auto-approved")
    return [f"flag: {reason}" if reason.startswith("--") else reason for reason in reasons]


def _summarize(tools: list[MCPToolRecord]) -> str:
    shown = [f"{tool.name} ({', '.join(tool.risk_tags)})" for tool in tools[:8]]
    extra = f" and {len(tools) - 8} more" if len(tools) > 8 else ""
    return "; ".join(shown) + extra


def audit_tools(servers: Iterable[MCPServerRecord]) -> list[AuditFinding]:
    findings = []
    seen_manifests: set[str] = set()
    for server in servers:
        tag_tools(server.tools)
        context = _context(server)
        flags = _flag_reasons(server)
        location = endpoint_location(server)
        first_manifest = location not in seen_manifests
        risky = [tool for tool in server.tools if tool.risk_tags] if first_manifest else []
        if server.tools:
            seen_manifests.add(location)

        severe = [tool for tool in risky if high_risk_tags() & set(tool.risk_tags)]
        if severe and server.auth_status == "unauthenticated":
            findings.append(
                make_finding(
                    "MCP-002",
                    description="Anyone who can reach this endpoint can call tools that change or control systems.",
                    evidence=f"{location}: {_summarize(severe)}",
                    evidence_key=location,
                    **context,
                )
            )
        if risky or flags:
            evidence = "; ".join(filter(None, [_summarize(risky) if risky else "", *flags]))
            findings.append(
                make_finding(
                    "MCP-006",
                    description="The server offers destructive or broad capabilities to whatever model is connected.",
                    evidence=evidence,
                    evidence_key=server.server_id,
                    **context,
                )
            )
        if not first_manifest:
            continue
        for tool in server.tools:
            indicators = poisoning_indicators(tool)
            if indicators:
                labels = ", ".join(label for label, _ in indicators)
                findings.append(
                    make_finding(
                        "MCP-010",
                        description=f"Tool {tool.name} carries text aimed at the model rather than the user: {labels}.",
                        evidence=f"tool {tool.name}: {indicators[0][1]}",
                        evidence_key=f"{location}|{tool.name}",
                        **context,
                    )
                )
    return findings
