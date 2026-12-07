from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

from .rules import secret_patterns

MASK = "***REDACTED***"
MAX_TEXT = 65_536

_SENSITIVE = r"token|secret|api[_-]?key|passw(?:or)?d|passwd|pwd|credential|private[_-]?key|access[_-]?key|authorization"
_VALUE = r"\"[^\"]*\"|'[^']*'|[^\s\"'&]+"

_MASKED = re.compile(r"[\w.\-]{0,12}\*{4}[\w\-]{4}|\*{3}REDACTED\*{3}")
_SAFE_EDGE = re.compile(r"[A-Za-z0-9_-]{4}")
_PLACEHOLDER_VALUE = re.compile(
    r"\$\{[^}]*\}|\$\([^)]*\)|\$[A-Z_][A-Z0-9_]*|\$env:\w+|%[A-Za-z_]\w*%|\{\{[^}]*\}\}|<[^<>]*>"
)

_URI_CREDENTIALS = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]{1,20}://)([^\s/:@\"']*):([^\s/\"']+)@")
_HTTP_USERINFO = re.compile(r"(https?://)([^\s/:@\"']+)@", re.IGNORECASE)
_HTTP_URL = re.compile(r"https?://[^\s\"'<>`|)]+", re.IGNORECASE)
_AUTH_SCHEME = re.compile(r"\b(bearer|basic)(\s+)([A-Za-z0-9._~+/=-]{16,})", re.IGNORECASE)
_KEY_VALUE = re.compile(
    rf"((?:{_SENSITIVE})[\w-]{{0,64}})([\"']?\s*=\s*|[\"']?:\s+|[\"']\s*:\s*)((?:bearer|basic|token)\s+)?({_VALUE})",
    re.IGNORECASE,
)
_HEADER_VALUE = re.compile(
    rf"\b(authorization|x-[\w-]{{1,40}}|api-?key)(\s*:\s*)((?:bearer|basic|token)\s+)?({_VALUE})",
    re.IGNORECASE,
)
_FLAG_VALUE = re.compile(
    rf"(?<!\S)([\"']?--?[\w-]{{0,40}}?(?:{_SENSITIVE}|key)[\w-]{{0,64}}[\"']?)(\s+)(?![\"']?-)({_VALUE})",
    re.IGNORECASE,
)
_OPAQUE_WORD = re.compile(r"(?<![\w/.\\@:+-])[A-Za-z0-9_-]{32,}(?![\w/.\\-])")
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")

_SENSITIVE_FLAG = re.compile(rf"--?[\w-]*(?:{_SENSITIVE}|key)[\w-]*", re.IGNORECASE)
_SENSITIVE_ASSIGNMENT = re.compile(rf"(-{{0,2}}[\w.-]*(?:{_SENSITIVE}|key)[\w-]*)=(.*)", re.IGNORECASE | re.DOTALL)
_SENSITIVE_HEADER = re.compile(
    rf"(authorization|x-[\w-]+|cookie|[\w-]*(?:{_SENSITIVE}|key)[\w-]*)\s*:\s*(.*)", re.IGNORECASE | re.DOTALL
)
_SENSITIVE_PARAM = re.compile(r"key|token|secret|auth|sig|pass|code|credential|session", re.IGNORECASE)


def is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER_VALUE.fullmatch(value.strip().strip("\"'")))


def is_masked(value: str) -> bool:
    return bool(_MASKED.fullmatch(value.strip("\"'")))


def mask(value: str) -> str:
    if is_masked(value):
        return value
    last = value[-4:]
    if len(value) >= 16 and _SAFE_EDGE.fullmatch(last):
        for pattern in secret_patterns():
            if pattern.prefix and value.startswith(pattern.prefix):
                return f"{pattern.prefix}****{last}"
    if len(value) >= 20 and _SAFE_EDGE.fullmatch(value[:4]) and _SAFE_EDGE.fullmatch(last):
        return f"{value[:4]}****{last}"
    return MASK


def _mask_value(value: str) -> str:
    quote = value[0] if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'" else ""
    inner = value[1:-1] if quote else value
    if not inner or is_placeholder(inner) or is_masked(inner):
        return value
    return f"{quote}{mask(inner)}{quote}"


def _entropy(text: str) -> float:
    total = len(text)
    return -sum(count / total * math.log2(count / total) for count in Counter(text).values())


def is_opaque_segment(segment: str) -> bool:
    if _UUID.fullmatch(segment):
        return True
    if not re.fullmatch(r"[A-Za-z0-9_\-=.~]{16,}", segment):
        return False
    return any(
        len(piece) >= 16
        and sum(char.isdigit() for char in piece) >= 2
        and any(char.isalpha() for char in piece)
        and _entropy(piece) >= 3.0
        for piece in re.split(r"[-_.~=]", segment)
    )


def _redact_opaque_word(match: re.Match[str]) -> str:
    word = match.group(0)
    strong = (
        sum(char.isdigit() for char in word) >= 3
        and any(char.isupper() for char in word)
        and any(char.islower() for char in word)
        and _entropy(word) >= 4.0
    )
    return mask(word) if strong else word


def _redact_keyed(match: re.Match[str]) -> str:
    key, separator, scheme, value = match.groups()
    return f"{key}{separator}{scheme or ''}{_mask_value(value)}"


def redact_url(url: str) -> str:
    try:
        parts = urlsplit(url)
        segments = [mask(seg) if is_opaque_segment(seg) else seg for seg in parts.path.split("/")]
        params = []
        for param in parts.query.split("&") if parts.query else []:
            key, sep, value = param.partition("=")
            if sep and value and (_SENSITIVE_PARAM.search(key) or is_opaque_segment(value)):
                value = _mask_value(value)
            params.append(f"{key}{sep}{value}")
        netloc = parts.netloc
        if "@" in netloc:
            user, _, host = netloc.rpartition("@")
            name, has_password, _ = user.partition(":")
            netloc = f"{name}:{MASK}@{host}" if has_password else f"{MASK}@{host}"
        return urlunsplit((parts.scheme, netloc, "/".join(segments), "&".join(params), parts.fragment))
    except ValueError:
        return MASK


def probe_safe_url(url: str) -> str | None:
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not host:
        return None
    if re.search(r"[${}<>%*\s\x00-\x1f]", host) or re.search(r"[${}<>*\s\x00-\x1f]", parts.path):
        return None
    if any(is_opaque_segment(segment) for segment in parts.path.split("/")):
        return None
    params = []
    for param in parts.query.split("&") if parts.query else []:
        key, _, value = param.partition("=")
        if _SENSITIVE_PARAM.search(key) or is_opaque_segment(value) or re.search(r"[${}<>*\s]", param):
            continue
        params.append(param)
    literal = f"[{host}]" if ":" in host else host
    netloc = f"{literal}:{port}" if port else literal
    clean = urlunsplit((parts.scheme.lower(), netloc, parts.path, "&".join(params), ""))
    return clean if redact_text(clean) == clean else None


def redact_text(text: str, known: Iterable[str] = ()) -> str:
    if not text:
        return text
    if len(text) > MAX_TEXT:
        text = text[:MAX_TEXT] + " [truncated]"
    for secret in sorted({item for item in known if len(item) >= 6}, key=len, reverse=True):
        text = text.replace(secret, mask(secret))
    for pattern in secret_patterns():
        text = pattern.regex.sub(lambda match: mask(match.group(0)), text)
    text = _URI_CREDENTIALS.sub(
        lambda m: m.group(0) if is_placeholder(m.group(3)) else f"{m.group(1)}{m.group(2)}:{MASK}@", text
    )
    text = _HTTP_USERINFO.sub(rf"\g<1>{MASK}@", text)
    text = _HTTP_URL.sub(lambda match: redact_url(match.group(0)), text)
    text = _AUTH_SCHEME.sub(lambda m: f"{m.group(1)}{m.group(2)}{mask(m.group(3))}", text)
    text = _KEY_VALUE.sub(_redact_keyed, text)
    text = _HEADER_VALUE.sub(_redact_keyed, text)
    text = _FLAG_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}{_mask_value(m.group(3))}", text)
    return _OPAQUE_WORD.sub(_redact_opaque_word, text)


def split_sensitive_arg(arg: str) -> tuple[str, str] | None:
    for pattern, joiner in ((_SENSITIVE_ASSIGNMENT, "="), (_SENSITIVE_HEADER, ": ")):
        match = pattern.fullmatch(arg)
        if match and match.group(2):
            return match.group(1) + joiner, match.group(2)
    return None


def is_sensitive_flag(arg: str) -> bool:
    return bool(_SENSITIVE_FLAG.fullmatch(arg))


def redact_args(args: list[str], known: Iterable[str] = ()) -> list[str]:
    secrets = {item for item in known if item}
    redacted: list[str] = []
    previous = ""
    for arg in args:
        pair = split_sensitive_arg(arg)
        if arg in secrets:
            redacted.append(mask(arg))
        elif is_sensitive_flag(previous) and not arg.startswith("-"):
            redacted.append(_mask_value(arg))
        elif pair:
            label, value = pair
            scheme, space, rest = value.partition(" ")
            if space and scheme.lower() in ("bearer", "basic", "token"):
                redacted.append(f"{label}{scheme} {_mask_value(rest.strip())}")
            else:
                redacted.append(f"{label}{_mask_value(value)}")
        else:
            redacted.append(redact_text(arg, secrets))
        previous = arg
    return redacted


def redact_tree(value: Any, known: Iterable[str] = ()) -> Any:
    secrets = tuple(known)
    if isinstance(value, str):
        return redact_text(value, secrets)
    if isinstance(value, dict):
        return {redact_text(str(key), secrets): redact_tree(item, secrets) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_tree(item, secrets) for item in value]
    return value
