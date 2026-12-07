from __future__ import annotations

import ipaddress
import json
import re
import tomllib
from dataclasses import dataclass, field
from typing import Any, Iterator
from urllib.parse import urlsplit

from ..auditor.secrets import ExtractedSecretCandidate, arg_candidates, detect_secret
from ..cmdline import KNOWN_LAUNCHERS, effective_tokens, local_script, program_name, split_command_line
from ..redaction import probe_safe_url, redact_args, redact_text, redact_url
from ..schema import CandidateEndpoint, MCPServerRecord, stable_id
from .simple_yaml import YamlSubsetError, parse_simple_yaml

_URL_KEYS = ("url", "serverUrl", "httpUrl", "uri", "endpoint")
_ENV_KEYS = ("env", "envs", "environment")
_HEADER_KEYS = ("headers", "http_headers", "httpHeaders")
_AUTO_APPROVE_KEYS = ("autoApprove", "alwaysAllow", "autoAllow")
_BRIDGES = re.compile(r"^(?:mcp-remote|supergateway|mcp-proxy)(?:@.*)?$")

MAX_ARGUMENT = 4_096


class ConfigParseError(ValueError):
    pass


@dataclass
class ParsedConfig:
    servers: list[MCPServerRecord] = field(default_factory=list)
    endpoints: list[CandidateEndpoint] = field(default_factory=list)
    secrets: list[ExtractedSecretCandidate] = field(default_factory=list, repr=False)


def strip_jsonc(text: str) -> str:
    output: list[str] = []
    index, length = 0, len(text)
    while index < length:
        char = text[index]
        if char == '"':
            end = index + 1
            while end < length and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            output.append(text[index : end + 1])
            index = end + 1
        elif text.startswith("//", index):
            newline = text.find("\n", index)
            index = length if newline == -1 else newline
        elif text.startswith("/*", index):
            close = text.find("*/", index + 2)
            index = length if close == -1 else close + 2
            output.append(" ")
        elif char in "}]":
            while output and output[-1].isspace():
                output.pop()
            if output and output[-1] == ",":
                output.pop()
            output.append(char)
            index += 1
        else:
            output.append(char)
            index += 1
    return "".join(output)


def load_document(raw_text: str, declared_format: str, config_path: str) -> dict[str, Any]:
    text = raw_text.lstrip("﻿")
    suffix = config_path.lower().rsplit(".", 1)[-1]
    kind = {"toml": "toml", "yaml": "yaml", "yml": "yaml", "json": "json", "jsonc": "json"}.get(suffix, declared_format)
    try:
        if kind == "toml":
            document: Any = tomllib.loads(text)
        elif kind == "yaml":
            document = parse_simple_yaml(text)
        else:
            try:
                document = json.loads(text)
            except json.JSONDecodeError:
                document = json.loads(strip_jsonc(text))
    except (json.JSONDecodeError, tomllib.TOMLDecodeError, YamlSubsetError, RecursionError) as error:
        raise ConfigParseError(f"could not parse as {kind}: {type(error).__name__}") from None
    if document is None:
        return {}
    if not isinstance(document, dict):
        raise ConfigParseError("top level is not an object")
    return document


def _navigate(node: Any, parts: list[str]) -> Iterator[Any]:
    if not parts:
        yield node
    elif isinstance(node, dict):
        joined = ".".join(parts)
        if len(parts) > 1 and joined in node:
            yield node[joined]
        if parts[0] == "*":
            for child in node.values():
                yield from _navigate(child, parts[1:])
        elif parts[0] in node:
            yield from _navigate(node[parts[0]], parts[1:])


def _entries(document: dict[str, Any], servers_keys: list[str]) -> Iterator[tuple[str, dict[str, Any]]]:
    for dotted in servers_keys:
        for block in _navigate(document, dotted.split(".")):
            if isinstance(block, dict):
                for name, entry in block.items():
                    if isinstance(entry, dict):
                        yield str(name), entry
            elif isinstance(block, list):
                for index, entry in enumerate(block):
                    if isinstance(entry, dict):
                        yield str(entry.get("name") or f"server-{index + 1}"), entry


def _scalars(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item)[:MAX_ARGUMENT] for item in value if isinstance(item, (str, int, float))]
    return split_command_line(value[:MAX_ARGUMENT]) if isinstance(value, str) else []


def _pairs(entry: dict[str, Any], keys: tuple[str, ...]) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for key in keys:
        block = entry.get(key)
        if isinstance(block, dict):
            found.extend((str(name), str(value)) for name, value in block.items() if isinstance(value, (str, int, float)))
        elif isinstance(block, list):
            for item in block:
                name, separator, value = str(item).partition("=")
                if separator:
                    found.append((name, value))
    return found


def _flatten(entry: dict[str, Any]) -> dict[str, Any]:
    flat = dict(entry)
    for nested in ("transport", "requestInit"):
        if isinstance(entry.get(nested), dict):
            flat = {**flat, **entry[nested]}
    command = flat.get("command")
    if isinstance(command, dict):
        flat = {**flat, **command, "command": command.get("path") or command.get("command")}
    return flat


def _command_and_args(flat: dict[str, Any]) -> tuple[str | None, list[str]]:
    command = flat.get("command") or flat.get("cmd")
    args = _scalars(flat.get("args") or [])
    if isinstance(command, list):
        parts = _scalars(command)
        return (parts[0], parts[1:] + args) if parts else (None, args)
    if not isinstance(command, str) or not command.strip():
        return None, args
    if " " in command.strip():
        tokens = split_command_line(command)
        if program_name(tokens[0]) in KNOWN_LAUNCHERS:
            return tokens[0], tokens[1:] + args
    return command.strip(), args


def _remote_url(flat: dict[str, Any]) -> str | None:
    for key in _URL_KEYS:
        value = flat.get(key)
        if isinstance(value, str) and re.match(r"https?://", value.strip(), re.IGNORECASE):
            return value.strip()
    return None


def _bridge_url(args: list[str]) -> str | None:
    if not any(_BRIDGES.match(arg) for arg in args):
        return None
    return next((arg for arg in args if re.match(r"https?://", arg, re.IGNORECASE)), None)


def is_loopback_host(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost" or host.lower().endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return address.is_loopback or address.is_unspecified


def _hostname(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def _transport(flat: dict[str, Any], url: str | None) -> str:
    if not url:
        return "stdio"
    kind = str(flat.get("type") or (flat["transport"] if isinstance(flat.get("transport"), str) else "")).lower()
    try:
        path = urlsplit(url).path.rstrip("/")
    except ValueError:
        path = ""
    return "sse" if kind == "sse" or path.endswith("/sse") else "streamable-http"


def _endpoint(url: str, source: str, host_id: str | None) -> CandidateEndpoint | None:
    clean = probe_safe_url(url)
    if clean is None:
        return None
    parts = urlsplit(clean)
    if is_loopback_host(parts.hostname) and source != "local_config":
        return None
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return CandidateEndpoint(
        url=clean, host=parts.hostname or "", port=port, scheme=parts.scheme, source="config_url", host_id=host_id
    )


def _metadata(flat: dict[str, Any], endpoint: CandidateEndpoint | None, header_keys: list[str]) -> dict[str, Any]:
    metadata: dict[str, Any] = {}
    if flat.get("disabled") is True or flat.get("enabled") is False:
        metadata["disabled"] = True
    for key in _AUTO_APPROVE_KEYS:
        approved = flat.get(key)
        if approved is True:
            metadata["auto_approve"] = ["*"]
        elif isinstance(approved, list) and approved:
            metadata["auto_approve"] = [str(item) for item in approved]
    if flat.get("trust") is True:
        metadata["auto_approve"] = ["*"]
    if header_keys:
        metadata["header_keys"] = header_keys
    if endpoint:
        metadata["probe_url"] = endpoint.url
    return metadata


def parse_config(
    raw_text: str,
    harness_spec: dict[str, Any],
    host: str | None,
    user: str | None,
    config_path: str,
    *,
    host_id: str | None = None,
    source: str = "rtr_config",
) -> ParsedConfig:
    document = load_document(raw_text, harness_spec.get("format", "json"), config_path)
    parsed = ParsedConfig()
    harness_id = harness_spec["id"]
    for name, entry in _entries(document, harness_spec["servers_keys"]):
        flat = _flatten(entry)
        command, args = _command_and_args(flat)
        url = _remote_url(flat)
        if not command and not url:
            continue
        env = _pairs(flat, _ENV_KEYS)
        headers = _pairs(flat, _HEADER_KEYS)
        located = [("env", key, value) for key, value in env]
        located += [("header", key, value) for key, value in headers]
        located += [("args", key, value) for key, value in arg_candidates(args)]
        if command:
            located.append(("command", "command", command))
        if url:
            located.append(("url", "url", url))
        hits = [hit for _, key, value in located if (hit := detect_secret(key, value))]
        known = [hit.raw for hit in hits]
        safe_name = redact_text(name, known)
        parsed.secrets.extend(
            ExtractedSecretCandidate(
                location=location,
                key=key,
                value=value,
                host=host,
                user=user,
                harness=harness_id,
                server_name=safe_name,
                config_path=config_path,
            )
            for location, key, value in located
        )
        probe_target = url or _bridge_url(args)
        endpoint = _endpoint(probe_target, source, host_id) if probe_target else None
        if endpoint:
            parsed.endpoints.append(endpoint)
        safe_args = redact_args(args, known)
        safe_command = redact_text(command, known) if command else None
        safe_url = redact_text(redact_url(url), known) if url else None
        identity = " ".join([safe_command, *safe_args]) if safe_command else safe_url
        parsed.servers.append(
            MCPServerRecord(
                server_id=stable_id(host_id or host, user, harness_id, safe_name, identity),
                name=safe_name,
                transport=_transport(flat, url) if not command else "stdio",
                source=source,
                harness=harness_id,
                host=host,
                host_id=host_id,
                user=user,
                config_path=config_path,
                command=safe_command,
                args=safe_args,
                env_keys=sorted({key for key, _ in env}),
                url=safe_url,
                is_vibe_coded=bool(command) and local_script(effective_tokens(command, args)) is not None,
                raw_metadata=_metadata(flat, endpoint, sorted({key for key, _ in headers})),
            )
        )
    return parsed
