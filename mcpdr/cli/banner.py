from __future__ import annotations

import os
import sys
from typing import Mapping, TextIO

TAGLINE = "MCP Detection & Response — Shadow MCP Discovery & Auditing"
FUNNEL = "scout  >  collect  >  probe  >  report"

ROWS = (
    ("##     ##  ######  ########", "########  ########"),
    ("###   ### ##    ## ##     ##", "##     ## ##     ##"),
    ("#### #### ##       ##     ##", "##     ## ##     ##"),
    ("## ### ## ##       ########", "##     ## ########"),
    ("##     ## ##       ##", "##     ## ##   ##"),
    ("##     ## ##    ## ##", "##     ## ##    ##"),
    ("##     ##  ######  ##", "########  ##     ##"),
)

_LEFT_WIDTH = max(len(left) for left, _ in ROWS) + 1
_BOLD, _RED, _DIM, _RESET = "\x1b[1m", "\x1b[1;31m", "\x1b[2m", "\x1b[0m"


def render(color: bool = False) -> str:
    lines = [""]
    for left, right in ROWS:
        padded = left.ljust(_LEFT_WIDTH)
        lines.append(f"  {_BOLD}{padded}{_RED}{right}{_RESET}" if color else f"  {padded}{right}")
    lines.append("")
    lines.append(f"  {_BOLD}{TAGLINE}{_RESET}" if color else f"  {TAGLINE}")
    lines.append(f"  {_DIM}{FUNNEL}{_RESET}" if color else f"  {FUNNEL}")
    return "\n".join(lines) + "\n"


def show(stream: TextIO | None = None, environ: Mapping[str, str] = os.environ) -> None:
    target = stream or sys.stderr
    color = target.isatty() and not environ.get("NO_COLOR")
    print(render(color), file=target, flush=True)
