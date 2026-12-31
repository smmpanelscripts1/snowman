from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass
class MatchHit:
    version: str | None
    confidence: int


class Pattern:
    def __init__(self, raw: str) -> None:
        self.raw = raw
        parts = raw.split("\\;")
        expr = parts[0] if parts else ""
        self.confidence = 100
        self.version: str | None = None
        for part in parts[1:]:
            if part.startswith("confidence:"):
                try:
                    self.confidence = min(100, int(part.split(":", 1)[1]))
                except ValueError:
                    pass
            elif part.startswith("version:"):
                self.version = part.split(":", 1)[1]
        self._always = expr == ""
        self._regex = None if self._always else compile_regex(expr)

    def is_match(self, haystack: str) -> MatchHit | None:
        if self._always:
            return MatchHit(None, self.confidence)
        if self._regex is None:
            return None
        try:
            found = self._regex.search(haystack)
        except re.error:
            return None
        if not found:
            return None
        groups = [found.group(0) or ""]
        groups.extend(g or "" for g in found.groups())
        version = resolve_version(self.version, groups) if self.version else None
        return MatchHit(version, self.confidence)


def compile_regex(expr: str) -> re.Pattern[str] | None:
    converted = convert_js_regex(expr)
    try:
        return re.compile(converted, re.IGNORECASE)
    except re.error:
        return None


def convert_js_regex(expr: str) -> str:
    out = []
    i = 0
    while i < len(expr):
        if (
            expr[i] == "("
            and i + 2 < len(expr)
            and expr[i + 1] == "?"
            and expr[i + 2] == "<"
            and (i + 3 >= len(expr) or expr[i + 3] not in "=!")
        ):
            out.append("(?P<")
            i += 3
            continue
        out.append(expr[i])
        i += 1
    return "".join(out)


def resolve_version(template: str, groups: list[str]) -> str | None:
    replaced = []
    i = 0
    while i < len(template):
        if template[i] == "\\" and i + 1 < len(template) and template[i + 1].isdigit():
            idx = int(template[i + 1])
            if idx < len(groups):
                replaced.append(groups[idx])
            i += 2
            continue
        replaced.append(template[i])
        i += 1
    text = "".join(replaced)
    if "?" in text and ":" in text.split("?", 1)[1]:
        cond, rest = text.split("?", 1)
        yes, no = rest.split(":", 1)
        text = yes if cond else no
    text = text.strip()
    return text or None


def parse_relation(raw: str) -> tuple[str, str | None, int]:
    parts = raw.split("\\;")
    name = parts[0]
    version = None
    confidence = 100
    for part in parts[1:]:
        if part.startswith("version:"):
            version = part.split(":", 1)[1]
        elif part.startswith("confidence:"):
            try:
                confidence = min(100, int(part.split(":", 1)[1]))
            except ValueError:
                pass
    return name, version, confidence
