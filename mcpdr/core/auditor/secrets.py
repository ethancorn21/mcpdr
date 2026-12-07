from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import parse_qsl, urlsplit

from ..redaction import MASK, is_masked, is_placeholder, is_sensitive_flag, mask, redact_text, split_sensitive_arg
from ..rules import secret_patterns
from ..schema import AuditFinding, ProcessObservation
from ..cmdline import split_command_line
from .findings import make_finding

__all__ = [
    "ExtractedSecretCandidate",
    "SecretHit",
    "arg_candidates",
    "detect_secret",
    "process_secret_findings",
    "redact_text",
    "secret_findings",
]

_SENSITIVE_KEY = re.compile(
    r"TOKEN|SECRET|API_?KEY|PASSWORD|PASSWD|PASSPHRASE|CREDENTIAL|PRIVATE_?KEY|ACCESS_?KEY|AUTHORIZATION|(?:^|_)(?:PWD|PAT|AUTH)$",
    re.IGNORECASE,
)
_NON_SECRET_KEY = re.compile(
    r"TOKENS$|TOKEN_(?:LIMIT|COUNT|BUDGET|URL|TYPE|ENDPOINT)|(?:FILE|PATH|DIR|URL|NAME|ENDPOINT)$", re.IGNORECASE
)
_URI = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]{1,20}://[^\s/:@\"']*:([^\s/\"']+)@")
_AUTH_VALUE = re.compile(r"(?:bearer|basic|token)\s+(\S+)", re.IGNORECASE)
_PLACEHOLDER = re.compile(
    r"x{6,}|your[_\- ]|[_\-]here$|^x{3,}|\bplaceholder\b|^change[_\-]?me$|^replace[_\-]|^example$|^dummy$|^todo$|^insert[_\-]",
    re.IGNORECASE,
)
_REFERENCE = re.compile(r"^(?:op|vault|keyring|keychain|aws-sm|gcp-sm|env|file|ref)(?:://|:)", re.IGNORECASE)
_EMBEDDED_REFERENCE = re.compile(r"\$\{[^}]+\}|\{\{[^}]+\}\}")
_PATH = re.compile(r"(?:~|\.{1,2}|[A-Za-z]:)?[/\\](?:[\w .@-]+[/\\])+[\w .@-]+")
_TRIVIAL = frozenset(("", "true", "false", "none", "null", "0", "1", "yes", "no", "required", "bearer", "basic"))


@dataclass
class ExtractedSecretCandidate:
    location: str
    key: str
    value: str = field(repr=False)
    host: str | None = None
    user: str | None = None
    harness: str | None = None
    server_name: str | None = None
    config_path: str | None = None


@dataclass(frozen=True)
class SecretHit:
    label: str
    redacted: str
    raw: str = field(repr=False)


def is_placeholder_secret(value: str) -> bool:
    text = value.strip().strip("\"'")
    if text.lower() in _TRIVIAL or is_placeholder(text) or is_masked(text):
        return True
    if _EMBEDDED_REFERENCE.search(text) or _REFERENCE.match(text) or _PLACEHOLDER.search(text):
        return True
    return len(set(text)) <= 2


def _is_sensitive_key(key: str) -> bool:
    normalized = key.lstrip("-").replace("-", "_").replace(".", "_")
    return bool(_SENSITIVE_KEY.search(normalized)) and not _NON_SECRET_KEY.search(normalized)


def _uniform_body(token: str, prefix: str) -> bool:
    return len(set(token.removeprefix(prefix).lower())) <= 2


def _query_secret(value: str) -> SecretHit | None:
    try:
        parts = urlsplit(value)
        params = parse_qsl(parts.query)
    except ValueError:
        return None
    for key, item in params:
        if (_is_sensitive_key(key) or key.lower() in ("key", "apikey", "sig", "code")) and not is_placeholder_secret(item):
            return SecretHit("credential in URL query", f"{key}={mask(item)}", item)
    return None


def detect_secret(key: str, value: str) -> SecretHit | None:
    for pattern in secret_patterns():
        match = pattern.regex.search(value)
        if match and not _uniform_body(match.group(0), pattern.prefix):
            return SecretHit(pattern.label, mask(match.group(0)), match.group(0))
    uri = _URI.search(value)
    if uri and not is_placeholder_secret(uri.group(1)):
        return SecretHit("connection string with inline password", redact_text(uri.group(0)) + "...", uri.group(1))
    if re.match(r"https?://", value, re.IGNORECASE):
        return _query_secret(value)
    if not _is_sensitive_key(key):
        return None
    auth = _AUTH_VALUE.fullmatch(value.strip())
    secret = auth.group(1) if auth else value.strip().strip("\"'")
    if is_placeholder_secret(secret) or _PATH.fullmatch(secret):
        return None
    return SecretHit("sensitive value", mask(secret), secret)


def arg_candidates(args: list[str]) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    previous = ""
    for index, arg in enumerate(args):
        pair = split_sensitive_arg(arg)
        if is_sensitive_flag(previous) and not arg.startswith("-"):
            found.append((previous, arg))
        elif pair:
            found.append((pair[0].rstrip(" :="), pair[1]))
        elif re.match(r"[A-Za-z_]\w*=", arg):
            name, _, value = arg.partition("=")
            found.append((name, value))
        else:
            found.append((f"arg[{index}]", arg))
        previous = arg
    return found


def secret_findings(candidates: Iterable[ExtractedSecretCandidate]) -> list[AuditFinding]:
    findings = []
    for candidate in candidates:
        hit = detect_secret(candidate.key, candidate.value)
        if hit is None:
            continue
        label = candidate.location if candidate.key == candidate.location else f"{candidate.location} {candidate.key}"
        where = f" in {candidate.config_path}" if candidate.config_path else ""
        findings.append(
            make_finding(
                "MCP-003",
                description=f"A {hit.label} is stored in plaintext in the {candidate.location} of this MCP server.",
                evidence=f"{label}: {hit.redacted} [{hit.label}]{where}",
                evidence_key="|".join(
                    str(part)
                    for part in (
                        candidate.user,
                        candidate.harness,
                        candidate.config_path,
                        candidate.location,
                        candidate.key,
                    )
                ),
                host=candidate.host,
                user=candidate.user,
                harness=candidate.harness,
                server_name=candidate.server_name,
            )
        )
    return findings


def process_secret_findings(process: ProcessObservation) -> list[AuditFinding]:
    seen: set[str] = set()
    candidates = []
    for key, value in arg_candidates(split_command_line(process.command_line)):
        hit = detect_secret(key, value)
        if hit is None or hit.raw in seen:
            continue
        seen.add(hit.raw)
        candidates.append(
            ExtractedSecretCandidate(
                location="process command line",
                key=key,
                value=value,
                host=process.hostname,
                user=process.user,
                server_name=process.image.replace("\\", "/").rsplit("/", 1)[-1],
            )
        )
    return secret_findings(candidates)
