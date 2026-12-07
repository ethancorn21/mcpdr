from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field, fields, replace
from datetime import datetime, timezone
from typing import Any, Iterable, TypeVar

from .redaction import probe_safe_url, redact_args, redact_text, redact_tree, redact_url

SCHEMA_VERSION = "1.0"
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

Record = TypeVar("Record")


class SchemaError(ValueError):
    pass


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def stable_id(*parts: object) -> str:
    joined = "\x1f".join("" if part is None else str(part) for part in parts)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


def _build(cls: type[Record], data: dict[str, Any]) -> Record:
    known = {item.name for item in fields(cls)}
    try:
        return cls(**{key: value for key, value in data.items() if key in known})
    except (TypeError, AttributeError) as error:
        raise SchemaError(f"invalid {cls.__name__}: {error}") from error


def _merge_unique(target: list[str], extra: Iterable[str]) -> None:
    target.extend(item for item in dict.fromkeys(extra) if item and item not in target)


@dataclass
class HostRecord:
    host_id: str
    hostname: str
    platform: str
    ips: list[str] = field(default_factory=list)
    users: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)


@dataclass
class ProcessObservation:
    host_id: str
    hostname: str
    user: str
    parent_process: str
    image: str
    command_line: str
    match_reason: str
    executions: int = 1
    first_seen: str | None = None
    last_seen: str | None = None

    def key(self) -> tuple[str, str, str, str, str]:
        return (self.host_id, self.user, self.parent_process, self.image, self.command_line)


@dataclass
class CandidateEndpoint:
    url: str | None
    host: str
    port: int | None
    scheme: str = "http"
    source: str = "siem_listener"
    host_id: str | None = None
    process_name: str | None = None
    command_line: str | None = None

    def key(self) -> tuple[str, str, int | None]:
        return (self.url or "", "" if self.url else self.host, None if self.url else self.port)


@dataclass
class MCPToolRecord:
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    risk_tags: list[str] = field(default_factory=list)


@dataclass
class MCPServerRecord:
    server_id: str
    name: str
    transport: str
    source: str
    harness: str | None = None
    host: str | None = None
    host_id: str | None = None
    user: str | None = None
    config_path: str | None = None
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env_keys: list[str] = field(default_factory=list)
    url: str | None = None
    auth_status: str = "unknown"
    protocol_version: str | None = None
    server_info: dict[str, Any] = field(default_factory=dict)
    tools: list[MCPToolRecord] = field(default_factory=list)
    is_vibe_coded: bool = False
    raw_metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MCPServerRecord:
        tools = [_build(MCPToolRecord, tool) for tool in data.get("tools", [])]
        return _build(cls, {**data, "tools": tools})

    def redacted(self) -> MCPServerRecord:
        tools = [
            MCPToolRecord(
                name=redact_text(tool.name),
                description=redact_text(tool.description),
                input_schema=redact_tree(tool.input_schema),
                risk_tags=list(tool.risk_tags),
            )
            for tool in self.tools
        ]
        return replace(
            self,
            name=redact_text(self.name),
            command=redact_text(self.command) if self.command else self.command,
            args=redact_args(self.args),
            url=redact_url(self.url) if self.url else self.url,
            server_info=redact_tree(self.server_info),
            tools=tools,
            raw_metadata=redact_tree(self.raw_metadata),
        )


@dataclass
class AuditFinding:
    finding_id: str
    rule_id: str
    severity: str
    category: str
    title: str
    description: str
    host: str | None = None
    user: str | None = None
    harness: str | None = None
    server_name: str | None = None
    evidence: str = ""
    remediation: str = ""

    def sort_key(self) -> tuple[int, str, str, str, str]:
        return (
            SEVERITY_ORDER.get(self.severity, 9),
            self.rule_id,
            self.host or "",
            self.server_name or "",
            self.finding_id,
        )


@dataclass
class RunState:
    schema_version: str = SCHEMA_VERSION
    run_id: str = ""
    created_at: str = ""
    updated_at: str = ""
    siem_provider: str | None = None
    hosts: dict[str, HostRecord] = field(default_factory=dict)
    processes: list[ProcessObservation] = field(default_factory=list)
    candidate_endpoints: list[CandidateEndpoint] = field(default_factory=list)
    mcp_servers: dict[str, MCPServerRecord] = field(default_factory=dict)
    findings: list[AuditFinding] = field(default_factory=list)

    @classmethod
    def new(cls, siem_provider: str | None = None) -> RunState:
        now = utc_now()
        return cls(run_id=uuid.uuid4().hex[:12], created_at=now, updated_at=now, siem_provider=siem_provider)

    def touch(self) -> None:
        self.updated_at = utc_now()

    def add_host(self, host: HostRecord) -> HostRecord:
        current = self.hosts.get(host.host_id)
        if current is None:
            self.hosts[host.host_id] = replace(
                host, ips=list(host.ips), users=list(host.users), sources=list(host.sources)
            )
            return self.hosts[host.host_id]
        if current.platform == "unknown":
            current.platform = host.platform
        if not current.hostname:
            current.hostname = host.hostname
        _merge_unique(current.ips, host.ips)
        _merge_unique(current.users, host.users)
        _merge_unique(current.sources, host.sources)
        return current

    def add_processes(self, processes: Iterable[ProcessObservation]) -> None:
        merged = {process.key(): process for process in self.processes}
        for process in processes:
            clean = replace(
                process,
                parent_process=redact_text(process.parent_process),
                image=redact_text(process.image),
                command_line=redact_text(process.command_line),
            )
            merged[clean.key()] = clean
        self.processes = list(merged.values())

    def add_process(self, process: ProcessObservation) -> None:
        self.add_processes([process])

    def add_endpoint(self, endpoint: CandidateEndpoint) -> bool:
        url = endpoint.url
        if url is not None:
            url = probe_safe_url(url)
            if url is None:
                return False
        clean = replace(
            endpoint, url=url, command_line=redact_text(endpoint.command_line) if endpoint.command_line else None
        )
        if any(clean.key() == existing.key() for existing in self.candidate_endpoints):
            return False
        self.candidate_endpoints.append(clean)
        return True

    def add_server(self, server: MCPServerRecord) -> MCPServerRecord:
        clean = server.redacted()
        current = self.mcp_servers.get(clean.server_id)
        if current is not None:
            if clean.auth_status == "unknown":
                clean.auth_status = current.auth_status
                clean.protocol_version = clean.protocol_version or current.protocol_version
                clean.server_info = clean.server_info or current.server_info
            clean.tools = clean.tools or current.tools
        self.mcp_servers[clean.server_id] = clean
        return clean

    def add_findings(self, findings: Iterable[AuditFinding]) -> None:
        merged = {finding.finding_id: finding for finding in self.findings}
        for finding in findings:
            merged[finding.finding_id] = replace(
                finding,
                server_name=redact_text(finding.server_name) if finding.server_name else finding.server_name,
                evidence=redact_text(finding.evidence),
                description=redact_text(finding.description),
            )
        self.findings = sorted(merged.values(), key=AuditFinding.sort_key)

    def hostname_for(self, host_id: str | None) -> str | None:
        host = self.hosts.get(host_id) if host_id else None
        return host.hostname if host else None

    def to_dict(self) -> dict[str, Any]:
        return redact_tree(asdict(self))

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RunState:
        if not isinstance(data, dict):
            raise SchemaError("run state must be a JSON object")
        version = str(data.get("schema_version", ""))
        if version.split(".")[0] != SCHEMA_VERSION.split(".")[0]:
            raise SchemaError(f"unsupported run state schema version {version or 'missing'!r}")
        try:
            return cls(
                schema_version=version,
                run_id=data.get("run_id", ""),
                created_at=data.get("created_at", ""),
                updated_at=data.get("updated_at", ""),
                siem_provider=data.get("siem_provider"),
                hosts={key: _build(HostRecord, item) for key, item in data.get("hosts", {}).items()},
                processes=[_build(ProcessObservation, item) for item in data.get("processes", [])],
                candidate_endpoints=[
                    _build(CandidateEndpoint, item) for item in data.get("candidate_endpoints", [])
                ],
                mcp_servers={
                    key: MCPServerRecord.from_dict(item) for key, item in data.get("mcp_servers", {}).items()
                },
                findings=[_build(AuditFinding, item) for item in data.get("findings", [])],
            )
        except (AttributeError, TypeError) as error:
            raise SchemaError(f"malformed run state: {error}") from error

    @classmethod
    def from_json(cls, text: str) -> RunState:
        try:
            return cls.from_dict(json.loads(text))
        except json.JSONDecodeError as error:
            raise SchemaError(f"run state is not valid JSON: {error}") from error
