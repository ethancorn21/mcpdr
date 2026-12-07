from __future__ import annotations

import re
from typing import Iterable
from urllib.parse import urlsplit

from ..cmdline import CONTAINER_RUNTIMES, effective_tokens, local_script, program_name, split_command_line
from ..rules import benign_child_patterns
from ..schema import AuditFinding, MCPServerRecord, ProcessObservation
from ..parsers.mcp_config import is_loopback_host
from .findings import make_finding

_EXACT_VERSION = re.compile(r"v?\d+\.\d+\.\d+[\w.+-]*")
_VOLUME_SOURCE = re.compile(r"^([A-Za-z]:[\\/]?[^:]*|[^:]+):")
_BROAD_SCOPE = re.compile(
    r"/|~/?|\$HOME/?|\$\{(?:env:)?HOME\}/?|\$\{userHome\}/?|%USERPROFILE%\\?|\$env:USERPROFILE\\?"
    r"|[A-Za-z]:[\\/]{0,2}|/(?:Users|home|root)/?|/(?:Users|home)/[^/]+/?|[A-Za-z]:[\\/]+Users(?:[\\/]+[^\\/]+)?[\\/]*",
    re.IGNORECASE,
)
_SENSITIVE_MOUNT = re.compile(r"/(?:etc|var|proc|sys|boot|dev)/?")
_VALUE_FLAGS = frozenset(
    "-v --volume -e --env --env-file -p --publish --name --network --net --mount -w --workdir -u --user --entrypoint "
    "--platform --add-host -l --label -m --memory --cpus --cap-add --cap-drop --security-opt --pull --restart "
    "-h --hostname --device --gpus --ipc --pid --tmpfs --shm-size --ulimit --log-driver --dns --link --volumes-from "
    "--userns --runtime --cidfile --expose --group-add --stop-timeout --network-alias --ip".split()
)


class ContainerRun:
    def __init__(self, tokens: list[str]) -> None:
        self.flags: list[tuple[str, str]] = []
        self.image: str | None = None
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if not token.startswith("-"):
                self.image = token
                return
            flag, equals, value = token.partition("=")
            if equals:
                self.flags.append((flag, value))
            elif flag in _VALUE_FLAGS and index + 1 < len(tokens):
                index += 1
                self.flags.append((flag, tokens[index]))
            elif re.fullmatch(r"-[vep].+", flag):
                self.flags.append((flag[:2], flag[2:]))
            else:
                self.flags.append((flag, ""))
            index += 1


def container_run(tokens: list[str]) -> ContainerRun | None:
    if not tokens or program_name(tokens[0]) not in CONTAINER_RUNTIMES:
        return None
    for verb in ("run", "create"):
        if verb in tokens:
            return ContainerRun(tokens[tokens.index(verb) + 1 :])
    return None


def server_tokens(server: MCPServerRecord) -> list[str]:
    return effective_tokens(server.command, server.args)


def _context(server: MCPServerRecord) -> dict[str, str | None]:
    return {"host": server.host, "user": server.user, "harness": server.harness, "server_name": server.name}


def _identity(server: MCPServerRecord) -> str:
    return f"{server.server_id}"


def _mount_source(value: str) -> str | None:
    if "," in value or value.startswith("type="):
        fields = dict(part.partition("=")[::2] for part in value.split(","))
        return fields.get("source") or fields.get("src")
    match = _VOLUME_SOURCE.match(value)
    return match.group(1) if match else None


def container_privileges(tokens: list[str]) -> list[str]:
    run = container_run(tokens)
    if run is None:
        return []
    reasons = []
    for flag, value in run.flags:
        if flag == "--privileged" and value.lower() != "false":
            reasons.append("--privileged")
        elif flag in ("--net", "--network", "--pid", "--ipc", "--userns") and value == "host":
            reasons.append(f"{flag}=host")
        elif flag == "--cap-add" and value.upper().removeprefix("CAP_") in ("ALL", "SYS_ADMIN", "SYS_PTRACE"):
            reasons.append(f"--cap-add={value}")
        elif flag in ("-v", "--volume", "--mount"):
            source = _mount_source(value)
            if "docker.sock" in value:
                reasons.append("Docker socket mount")
            elif source and (_BROAD_SCOPE.fullmatch(source) or _SENSITIVE_MOUNT.fullmatch(source)):
                reasons.append(f"broad host mount {value}")
    return list(dict.fromkeys(reasons))


def unpinned_package(tokens: list[str]) -> str | None:
    if not tokens:
        return None
    run = container_run(tokens)
    if run is not None:
        return _unpinned_image(run.image)
    runner = program_name(tokens[0])
    rest = tokens[1:]
    if runner in ("npx", "bunx", "pnpx"):
        return _unpinned_npm(rest)
    if (runner, rest[:1]) in (("npm", ["exec"]), ("pnpm", ["dlx"]), ("yarn", ["dlx"]), ("bun", ["x"])):
        return _unpinned_npm(rest[1:])
    if runner == "uvx":
        return _unpinned_python(rest)
    if runner == "uv" and rest[:2] == ["tool", "run"]:
        return _unpinned_python(rest[2:])
    if runner == "pipx" and rest[:1] == ["run"]:
        return _unpinned_python(rest[1:])
    return None


def _package_argument(rest: list[str], package_flags: tuple[str, ...], value_flags: tuple[str, ...]) -> str | None:
    index = 0
    while index < len(rest):
        token = rest[index]
        flag, equals, value = token.partition("=")
        if flag in package_flags:
            return value if equals else (rest[index + 1] if index + 1 < len(rest) else None)
        if flag in value_flags and not equals:
            index += 2
            continue
        if not token.startswith("-"):
            return token
        index += 1
    return None


def _is_local(package: str) -> bool:
    return package.startswith((".", "/", "~", "file:")) or bool(re.match(r"[A-Za-z]:[\\/]", package))


def _unpinned_npm(rest: list[str]) -> str | None:
    package = _package_argument(rest, ("-p", "--package"), ("--registry", "--cache", "-c", "--call"))
    if not package or _is_local(package):
        return None
    if "://" in package or package.startswith(("github:", "git+")):
        return None if re.search(r"#[0-9a-f]{40}$", package) else package
    name, _, version = package[1:].partition("@") if package.startswith("@") else package.partition("@")
    return None if name and _EXACT_VERSION.fullmatch(version) else package


def _unpinned_python(rest: list[str]) -> str | None:
    value_flags = ("-p", "--python", "--with", "--index", "--index-url", "--default-index", "--directory", "--spec")
    package = _package_argument(rest, ("--from", "--spec"), tuple(flag for flag in value_flags if flag != "--spec"))
    if not package or _is_local(package):
        return None
    if package.startswith("git+"):
        return None if re.search(r"@[0-9a-f]{40}(?:#|$)", package) else package
    _, separator, version = package.partition("==" if "==" in package else "@")
    return None if separator and _EXACT_VERSION.fullmatch(version) else package


def _unpinned_image(image: str | None) -> str | None:
    if not image or "@sha256:" in image:
        return None
    tag = image.rsplit("/", 1)[-1].partition(":")[2]
    return image if tag in ("", "latest") else None


def broad_filesystem_scope(server: MCPServerRecord, tokens: list[str]) -> str | None:
    if "filesystem" not in server.name.lower() and not any("filesystem" in token.lower() for token in tokens):
        return None
    if container_run(tokens) is not None:
        return None
    return next((token for token in tokens[1:] if _BROAD_SCOPE.fullmatch(token)), None)


def audit_server_posture(server: MCPServerRecord) -> list[AuditFinding]:
    tokens = server_tokens(server)
    context = _context(server)
    findings = []

    privileges = container_privileges(tokens)
    if privileges:
        findings.append(
            make_finding(
                "MCP-004",
                description="The container running this MCP server can take over the host it runs on.",
                evidence=f"grants {'; '.join(privileges)}",
                evidence_key=_identity(server),
                **context,
            )
        )

    scope = broad_filesystem_scope(server, tokens)
    if scope:
        findings.append(
            make_finding(
                "MCP-005",
                description="The filesystem server can read and write everything under a root or home directory.",
                evidence=f"granted scope: {scope}",
                evidence_key=_identity(server),
                **context,
            )
        )

    package = unpinned_package(tokens)
    if package:
        findings.append(
            make_finding(
                "MCP-007",
                description="Each launch can fetch and run a different, unreviewed version of this package.",
                evidence=f"{program_name(tokens[0])} runs {package}",
                evidence_key=_identity(server),
                **context,
            )
        )

    if server.is_vibe_coded:
        script = local_script(tokens) or server.command or server.name
        findings.append(
            make_finding(
                "MCP-008",
                description="This MCP server is a local script with no package provenance.",
                evidence=f"runs {script}",
                evidence_key=_identity(server),
                **context,
            )
        )
    return findings


def audit_endpoints(servers: Iterable[MCPServerRecord]) -> list[AuditFinding]:
    findings = []
    seen_unauthenticated: set[str] = set()
    seen_plaintext: set[str] = set()
    for server in servers:
        location = endpoint_location(server)
        if server.auth_status == "unauthenticated" and location not in seen_unauthenticated:
            seen_unauthenticated.add(location)
            findings.append(
                make_finding(
                    "MCP-001",
                    description="The MCP handshake succeeded without any credentials.",
                    evidence=f"{location} answered initialize over {server.transport}; tools listed: {len(server.tools)}",
                    evidence_key=location,
                    **_context(server),
                )
            )
        if _is_plaintext_remote(server.url) and location not in seen_plaintext:
            seen_plaintext.add(location)
            findings.append(
                make_finding(
                    "MCP-009",
                    description="Prompts, tool results and credentials cross the network unencrypted.",
                    evidence=f"{server.url}",
                    evidence_key=location,
                    **_context(server),
                )
            )
    return findings


def endpoint_location(server: MCPServerRecord) -> str:
    return str(server.raw_metadata.get("probe_url") or server.url or server.server_id)


def _is_plaintext_remote(url: str | None) -> bool:
    if not url or not url.lower().startswith("http://"):
        return False
    try:
        return not is_loopback_host(urlsplit(url).hostname)
    except ValueError:
        return False


def process_script(process: ProcessObservation) -> str | None:
    if any(pattern.search(process.command_line) for pattern in benign_child_patterns()):
        return None
    tokens = split_command_line(process.command_line)
    return local_script(effective_tokens(tokens[0], tokens[1:])) if tokens else None


def audit_processes(
    processes: Iterable[ProcessObservation], servers: Iterable[MCPServerRecord]
) -> list[AuditFinding]:
    covered: dict[str | None, list[str]] = {}
    for server in servers:
        if server.command and server.source != "siem_process":
            covered.setdefault(server.host_id, []).append(" ".join([server.command, *server.args]))
    findings = []
    seen: set[tuple[str, str, str]] = set()
    for process in processes:
        if process.match_reason != "ai_client_child":
            continue
        script = process_script(process)
        if script is None or any(script in known for known in covered.get(process.host_id, [])):
            continue
        if (process.host_id, process.user, script) in seen:
            continue
        seen.add((process.host_id, process.user, script))
        findings.append(
            make_finding(
                "MCP-008",
                description="An AI client launched a local script that matches no collected MCP configuration.",
                evidence=f"{process.parent_process} launched: {process.command_line[:300]}",
                evidence_key=f"{process.user}|{script}",
                host=process.hostname,
                user=process.user,
                server_name=re.split(r"[/\\]", script)[-1],
            )
        )
    return findings
