from __future__ import annotations

import unicodedata


def plain(value: object) -> str:
    text = "" if value is None else str(value)
    cleaned = "".join(" " if unicodedata.category(char) in ("Cc", "Cf", "Zl", "Zp", "Co", "Cn", "Cs") else char for char in text)
    return " ".join(cleaned.split())
