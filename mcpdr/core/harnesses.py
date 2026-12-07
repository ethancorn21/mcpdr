from __future__ import annotations

import copy
from functools import lru_cache
from typing import Any

from .rules import load_data

PLATFORMS = ("windows", "macos", "linux")

USER_ROOTS = {"windows": "C:\\Users", "macos": "/Users", "linux": "/home"}

SYSTEM_PROFILES = frozenset(
    name.lower()
    for name in ("Public", "Default", "Default User", "All Users", "Shared", ".localized", "lost+found", "Guest")
)


@lru_cache(maxsize=1)
def _registry() -> dict[str, Any]:
    return load_data("harnesses.json")


def load_harnesses() -> list[dict[str, Any]]:
    return copy.deepcopy(_registry()["harnesses"])


def get_harness(harness_id: str) -> dict[str, Any]:
    for harness in load_harnesses():
        if harness["id"] == harness_id:
            return harness
    raise KeyError(harness_id)


def all_process_names() -> list[str]:
    seen: dict[str, str] = {}
    for harness in _registry()["harnesses"]:
        for name in harness["process_names"]:
            seen.setdefault(name.lower(), name)
    return sorted(seen.values(), key=str.lower)


def process_stems(names: list[str] | None = None) -> list[str]:
    stems = {name.lower().removesuffix(".exe") for name in (names or all_process_names())}
    return sorted(stems)


def home_for_user(platform: str, user: str) -> str:
    if platform == "linux" and user == "root":
        return "/root"
    separator = "\\" if platform == "windows" else "/"
    return f"{USER_ROOTS[platform]}{separator}{user}"


def config_paths(harness: dict[str, Any], platform: str, home: str) -> list[str]:
    paths = []
    for template in harness["config_paths"].get(platform, []):
        paths.append(home + template[1:] if template.startswith("~") else template)
    return paths
