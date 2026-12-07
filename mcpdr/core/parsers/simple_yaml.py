from __future__ import annotations

import re
from typing import Any

_KEY = re.compile(r"(\"[^\"]*\"|'[^']*'|[^\s#:\-\[\]{}\"'][^:]*?)\s*:(?:\s+(.*))?$")
_BLOCK_SCALAR = re.compile(r"[|>][+-]?\d*$")


class YamlSubsetError(ValueError):
    pass


def _strip_comment(line: str) -> str:
    quote = ""
    for index, char in enumerate(line):
        if quote:
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


def _scalar(text: str) -> Any:
    value = text.strip()
    if value.startswith("[") and value.endswith("]"):
        return [_scalar(part) for part in _split_flow(value[1:-1])]
    if value.startswith("{") and value.endswith("}"):
        pairs = (part.partition(":") for part in _split_flow(value[1:-1]))
        return {str(_scalar(key)): _scalar(item) for key, _, item in pairs}
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    lowered = value.lower()
    if lowered in ("true", "false"):
        return lowered == "true"
    if lowered in ("null", "~", ""):
        return None
    if re.fullmatch(r"-?\d{1,18}", value):
        return int(value)
    return value


def _split_flow(text: str) -> list[str]:
    parts, current, quote, depth = [], "", "", 0
    for char in text:
        if quote:
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(current)
            current = ""
            continue
        current += char
    if current.strip():
        parts.append(current)
    return parts


class _Parser:
    def __init__(self, text: str) -> None:
        self.lines: list[tuple[int, str]] = []
        for raw in text.splitlines():
            line = _strip_comment(raw.replace("\t", "  ")).rstrip()
            if line.strip() and line.strip() not in ("---", "..."):
                self.lines.append((len(line) - len(line.lstrip()), line.strip()))
        self.position = 0

    def peek(self) -> tuple[int, str] | None:
        return self.lines[self.position] if self.position < len(self.lines) else None

    def block(self) -> Any:
        current = self.peek()
        if current is None:
            return None
        indent, text = current
        return self.sequence(indent) if self.is_item(text) else self.mapping(indent)

    @staticmethod
    def is_item(text: str) -> bool:
        return text == "-" or text.startswith("- ")

    def mapping(self, indent: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        while (current := self.peek()) and current[0] == indent and not self.is_item(current[1]):
            match = _KEY.match(current[1])
            if not match:
                raise YamlSubsetError("unsupported YAML construct")
            key = match.group(1).strip("\"'")
            self.position += 1
            result[key] = self.value(indent, (match.group(2) or "").strip())
        following = self.peek()
        if following and following[0] > indent:
            raise YamlSubsetError("inconsistent YAML indentation")
        return result

    def value(self, indent: int, rest: str) -> Any:
        if _BLOCK_SCALAR.match(rest):
            collected = []
            while (current := self.peek()) and current[0] > indent:
                collected.append(current[1])
                self.position += 1
            return "\n".join(collected)
        if rest:
            return _scalar(rest)
        following = self.peek()
        if following and (following[0] > indent or (following[0] == indent and self.is_item(following[1]))):
            return self.block()
        return None

    def sequence(self, indent: int) -> list[Any]:
        items: list[Any] = []
        while (current := self.peek()) and current[0] == indent and self.is_item(current[1]):
            body = current[1][1:]
            rest = body.strip()
            if not rest:
                self.position += 1
                items.append(self.block())
            elif _KEY.match(rest):
                inner = indent + 1 + len(body) - len(body.lstrip())
                self.lines[self.position] = (inner, rest)
                items.append(self.mapping(inner))
            else:
                self.position += 1
                items.append(_scalar(rest))
        return items


def parse_simple_yaml(text: str) -> Any:
    parser = _Parser(text)
    result = parser.block()
    if parser.peek() is not None:
        raise YamlSubsetError("unsupported YAML structure")
    return result
