from __future__ import annotations

import os
import tempfile
from pathlib import Path

from mcpdr.core.schema import RunState


def write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def load_state(path: Path) -> RunState:
    return RunState.from_json(path.read_text(encoding="utf-8"))


def save_state(state: RunState, path: Path) -> None:
    write_private(path, state.to_json() + "\n")
