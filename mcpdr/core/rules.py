from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    severity: str
    category: str
    title: str
    remediation: str


@dataclass(frozen=True)
class LabelledPattern:
    label: str
    regex: re.Pattern[str]
    prefix: str = ""
    scope: str = "all"


def load_data(name: str) -> dict[str, Any]:
    return json.loads(resources.files("mcpdr.core").joinpath("data", name).read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def _raw() -> dict[str, Any]:
    return load_data("rules.json")


@lru_cache(maxsize=1)
def rule_catalog() -> dict[str, RuleMeta]:
    return {rule_id: RuleMeta(rule_id=rule_id, **meta) for rule_id, meta in _raw()["rules"].items()}


@lru_cache(maxsize=1)
def secret_patterns() -> tuple[LabelledPattern, ...]:
    return tuple(
        LabelledPattern(entry["label"], re.compile(entry["pattern"]), entry["prefix"])
        for entry in _raw()["secret_patterns"]
    )


@lru_cache(maxsize=1)
def tool_risk_patterns() -> tuple[LabelledPattern, ...]:
    flags = re.IGNORECASE | re.DOTALL
    return tuple(
        LabelledPattern(entry["tag"], re.compile(entry["pattern"], flags), scope=entry["scope"])
        for entry in _raw()["tool_risk_patterns"]
    )


@lru_cache(maxsize=1)
def poisoning_patterns() -> tuple[LabelledPattern, ...]:
    return tuple(
        LabelledPattern(entry["label"], re.compile(entry["pattern"], re.IGNORECASE))
        for entry in _raw()["poisoning_patterns"]
    )


@lru_cache(maxsize=1)
def benign_child_patterns() -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(pattern, re.IGNORECASE) for pattern in _raw()["benign_child_patterns"])


def high_risk_tags() -> frozenset[str]:
    return frozenset(_raw()["high_risk_tags"])


def risky_flags() -> frozenset[str]:
    return frozenset(_raw()["risky_flags"])


def siem_patterns() -> dict[str, Any]:
    return dict(_raw()["siem"])
