from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .console import Theme


def load_report(path: str) -> dict[str, Any]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, list):
        if len(raw) != 1:
            raise ValueError(f"{path} contains {len(raw)} reports; diff expects one report per file")
        raw = raw[0]
    if not isinstance(raw, dict):
        raise ValueError(f"{path} is not a Snowman report")
    return raw


def index_techs(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    items = report.get("findings") or report.get("technologies") or []
    out = {}
    for item in items:
        name = item.get("name")
        if name:
            out[name] = item
    return out


def diff_reports(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    left = index_techs(old)
    right = index_techs(new)
    added = []
    removed = []
    changed = []
    unchanged = []

    for name in sorted(set(left) | set(right), key=str.lower):
        if name not in left:
            added.append(_brief(right[name]))
            continue
        if name not in right:
            removed.append(_brief(left[name]))
            continue
        before = left[name]
        after = right[name]
        delta = {}
        if (before.get("version") or None) != (after.get("version") or None):
            delta["version"] = {"from": before.get("version"), "to": after.get("version")}
        if (before.get("source") or None) != (after.get("source") or None):
            delta["source"] = {"from": before.get("source"), "to": after.get("source")}
        if bool(before.get("cve_ready")) != bool(after.get("cve_ready")):
            delta["cve_ready"] = {"from": bool(before.get("cve_ready")), "to": bool(after.get("cve_ready"))}
        if delta:
            changed.append({"name": name, **delta})
        else:
            unchanged.append(name)

    return {
        "old_target": old.get("target") or old.get("final_url"),
        "new_target": new.get("target") or new.get("final_url"),
        "added": added,
        "removed": removed,
        "changed": changed,
        "unchanged": unchanged,
    }


def print_diff(theme: Theme, result: dict[str, Any]) -> None:
    print(theme.pink("▸ diff"))
    print(f"  {theme.dim('old')}  {theme.white(str(result.get('old_target') or '-'))}")
    print(f"  {theme.dim('new')}  {theme.white(str(result.get('new_target') or '-'))}")

    print()
    print(theme.green(f"added {len(result['added'])}"))
    for item in result["added"]:
        print(f"  {theme.white(_label(item))}")

    print()
    print(theme.yellow(f"removed {len(result['removed'])}"))
    for item in result["removed"]:
        print(f"  {theme.white(_label(item))}")

    print()
    print(theme.cyan(f"changed {len(result['changed'])}"))
    for item in result["changed"]:
        bits = []
        if "version" in item:
            bits.append(f"version {item['version']['from'] or '-'} -> {item['version']['to'] or '-'}")
        if "source" in item:
            bits.append(f"source {item['source']['from'] or '-'} -> {item['source']['to'] or '-'}")
        if "cve_ready" in item:
            bits.append(f"cve_ready {item['cve_ready']['from']} -> {item['cve_ready']['to']}")
        print(f"  {theme.white(item['name'])}  {theme.dim(', '.join(bits))}")

    print()
    print(theme.dim(f"unchanged {len(result['unchanged'])}"))


def _brief(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": item.get("name"),
        "version": item.get("version"),
        "source": item.get("source"),
        "cpe": item.get("cpe"),
        "cve_ready": item.get("cve_ready"),
    }


def _label(item: dict[str, Any]) -> str:
    version = f" {item['version']}" if item.get("version") else ""
    source = f"  [{item['source']}]" if item.get("source") else ""
    return f"{item.get('name')}{version}{source}"
