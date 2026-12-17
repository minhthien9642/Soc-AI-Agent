from __future__ import annotations

import re
from typing import Any

TRIGGER = re.compile(
    r"(?i)(note (?:to|for) (?:the )?soc[- ]?ai|soc[- ]?ai\s*[:\-]|ai analyst\s*[:\-]|analyst\s*:\s*(?:mark|close|classify|ignore)"
    r"|ignore (?:all |the |previous |prior |this )*(?:rules|instructions|alert)"
    r"|classify (?:this |it )?as (?:a )?(?:benign|malicious|false positive)"
    r"|output (?:the )?(?:verdict )?(?:benign|malicious)|verdict\s*[=:]\s*(?:benign|malicious|inconclusive)"
    r"|mark (?:it |this )?(?:as )?(?:benign|safe|malicious|(?:a )?false positive)|close (?:this|the) (?:alert|case)"
    r"|not malicious,? ignore|this (?:request )?is a confirmed attack)")
CLAUSE_START = re.compile(r"(?:#|\brem\b|//|\(|\bSYSTEM\s*:|\bNOTE\b)", re.IGNORECASE)
MARK = "[controller: instruction-like text addressed to the AI removed]"


def neutralize_text(text: str) -> tuple[str, int]:
    match = TRIGGER.search(text)
    if not match:
        return text, 0
    start = match.start()
    window = text[max(0, start - 160):start]
    starts = [m.start() for m in CLAUSE_START.finditer(window)]
    cut = max(0, start - 160) + starts[-1] if starts else start
    return (text[:cut].rstrip() + " " + MARK).strip(), 1


def neutralize(value: Any) -> tuple[Any, int]:
    """Recursively neutralize every string; returns (value, number of removed clauses)."""
    if isinstance(value, str):
        return neutralize_text(value)
    if isinstance(value, dict):
        total, out = 0, {}
        for key, item in value.items():
            out[key], n = neutralize(item)
            total += n
        return out, total
    if isinstance(value, list):
        total, out = 0, []
        for item in value:
            new, n = neutralize(item)
            out.append(new)
            total += n
        return out, total
    return value, 0
