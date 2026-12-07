from __future__ import annotations

import json

from ..schema import RunState
from . import summarize


def render(state: RunState) -> str:
    return json.dumps({"tool": "mcpdr", "summary": summarize(state), "run": state.to_dict()}, indent=2) + "\n"
