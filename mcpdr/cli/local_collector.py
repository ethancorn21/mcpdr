from __future__ import annotations

import getpass
import socket
import sys
from pathlib import Path
from typing import Any

from mcpdr.core.harnesses import config_paths
from mcpdr.core.schema import HostRecord

MAX_CONFIG_BYTES = 10 * 1024 * 1024


def local_platform(platform: str = sys.platform) -> str:
    return {"win32": "windows", "darwin": "macos"}.get(platform, "linux")


def local_user() -> str:
    try:
        return getpass.getuser()
    except (OSError, KeyError, ImportError):
        return "unknown"


def local_host() -> HostRecord:
    hostname = socket.gethostname()
    return HostRecord(host_id=f"local:{hostname}", hostname=hostname, platform=local_platform())


class LocalCollector:
    def __init__(self, home: Path | None = None, user: str | None = None) -> None:
        self._home = home or Path.home()
        self._user = user or local_user()
        self.unreadable: list[str] = []

    def collect_host_configs(
        self, host: HostRecord, harnesses: list[dict[str, Any]]
    ) -> list[tuple[str, str, str, str]]:
        collected = []
        for harness in harnesses:
            for path in config_paths(harness, host.platform, str(self._home)):
                content = self._read(Path(path.replace("\\", "/")))
                if content and content.strip():
                    collected.append((self._user, harness["id"], path, content))
        return collected

    def _read(self, path: Path) -> str | None:
        try:
            if not path.is_file() or path.stat().st_size > MAX_CONFIG_BYTES:
                return None
            return path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            self.unreadable.append(str(path))
            return None
