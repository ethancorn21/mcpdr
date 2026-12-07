from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path
from typing import Any, Mapping

DEFAULT_CONFIG: dict[str, Any] = {
    "siem": "crowdstrike",
    "crowdstrike": {
        "base_url": "https://api.crowdstrike.com",
        "repository": "search-all",
        "rtr_enabled": True,
    },
    "sentinel": {"tenant_id": "", "workspace_id": ""},
    "splunk": {"base_url": ""},
    "chronicle": {"project": "", "region": "us", "instance": ""},
    "elastic": {"base_url": ""},
    "probe": {"rate_limit_rps": 5.0, "timeout_seconds": 4.0, "max_workers": 5},
    "default_lookback_days": 7,
}


class ConfigError(ValueError):
    pass


def config_path(platform: str = sys.platform, environ: Mapping[str, str] = os.environ) -> Path:
    override = environ.get("MCPDR_CONFIG")
    if override:
        return Path(override).expanduser()
    if platform == "win32":
        root = environ.get("APPDATA")
        base = Path(root) if root else Path.home() / "AppData" / "Roaming"
    else:
        base = Path.home() / ".config"
    return base / "mcpdr" / "config.json"


def _overlay(base: dict[str, Any], extra: Mapping[str, Any]) -> dict[str, Any]:
    for key, value in extra.items():
        if isinstance(value, Mapping) and isinstance(base.get(key), dict):
            _overlay(base[key], value)
        else:
            base[key] = value
    return base


def load_config(path: Path | None = None) -> dict[str, Any]:
    target = path or config_path()
    merged = copy.deepcopy(DEFAULT_CONFIG)
    try:
        text = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        return merged
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        raise ConfigError(f"{target} is not valid JSON: {error}") from error
    if not isinstance(data, dict):
        raise ConfigError(f"{target} must contain a JSON object")
    return _overlay(merged, data)


def save_config(config: Mapping[str, Any], path: Path | None = None) -> Path:
    target = path or config_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return target
