from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .pattern import Pattern, parse_relation


@dataclass
class DomRule:
    selector: str
    exists: Pattern | None = None
    text: Pattern | None = None
    attributes: list[tuple[str, Pattern]] = field(default_factory=list)
    runtime_only: bool = False


@dataclass
class Relation:
    name: str
    version: str | None
    confidence: int


@dataclass
class Technology:
    name: str
    cats: list[int]
    description: str | None = None
    website: str | None = None
    cpe: str | None = None
    cookies: list[tuple[str, Pattern]] = field(default_factory=list)
    headers: list[tuple[str, Pattern]] = field(default_factory=list)
    meta: list[tuple[str, Pattern]] = field(default_factory=list)
    html: list[Pattern] = field(default_factory=list)
    text: list[Pattern] = field(default_factory=list)
    css: list[Pattern] = field(default_factory=list)
    script_src: list[Pattern] = field(default_factory=list)
    scripts: list[Pattern] = field(default_factory=list)
    url: list[Pattern] = field(default_factory=list)
    robots: list[Pattern] = field(default_factory=list)
    js: list[tuple[str, Pattern]] = field(default_factory=list)
    dom: list[DomRule] = field(default_factory=list)
    dns: list[tuple[str, list[Pattern]]] = field(default_factory=list)
    cert_issuer: Pattern | None = None
    xhr: list[Pattern] = field(default_factory=list)
    probe: list[tuple[str, Pattern]] = field(default_factory=list)
    implies: list[Relation] = field(default_factory=list)
    requires: list[str] = field(default_factory=list)
    requires_category: list[int] = field(default_factory=list)
    excludes: list[str] = field(default_factory=list)


@dataclass
class Database:
    technologies: list[Technology]
    categories: dict[int, str]

    def category_name(self, cat_id: int) -> str:
        return self.categories.get(cat_id, "Other")


def load_database(root: Path) -> Database:
    categories = {}
    cat_path = root / "categories.json"
    if cat_path.exists():
        raw = json.loads(cat_path.read_text(encoding="utf-8"))
        for key, spec in raw.items():
            try:
                categories[int(key)] = spec.get("name", "Other")
            except ValueError:
                continue

    technologies: list[Technology] = []
    tech_dir = root / "technologies"
    for path in sorted(tech_dir.glob("*.json")):
        obj = json.loads(path.read_text(encoding="utf-8"))
        for name, spec in obj.items():
            if isinstance(spec, dict):
                technologies.append(parse_technology(name, spec))
    technologies.sort(key=lambda t: t.name.lower())
    return Database(technologies, categories)


def parse_technology(name: str, spec: dict) -> Technology:
    return Technology(
        name=name,
        cats=[int(x) for x in spec.get("cats", []) if str(x).isdigit() or isinstance(x, int)],
        description=spec.get("description"),
        website=spec.get("website"),
        cpe=spec.get("cpe"),
        cookies=named_patterns(spec.get("cookies")),
        headers=named_patterns(spec.get("headers")),
        meta=named_patterns(spec.get("meta")),
        html=pattern_list(spec.get("html")),
        text=pattern_list(spec.get("text")),
        css=pattern_list(spec.get("css")),
        script_src=pattern_list(spec.get("scriptSrc")),
        scripts=pattern_list(spec.get("scripts")),
        url=pattern_list(spec.get("url")),
        robots=pattern_list(spec.get("robots")),
        js=named_patterns(spec.get("js")),
        dom=parse_dom(spec.get("dom")),
        dns=parse_dns(spec.get("dns")),
        cert_issuer=Pattern(spec["certIssuer"]) if isinstance(spec.get("certIssuer"), str) else None,
        xhr=pattern_list(spec.get("xhr")),
        probe=named_patterns(spec.get("probe")),
        implies=parse_relations(spec.get("implies")),
        requires=string_list(spec.get("requires")),
        requires_category=[int(x) for x in spec.get("requiresCategory", [])] if isinstance(spec.get("requiresCategory"), list) else [],
        excludes=string_list(spec.get("excludes")),
    )


def string_list(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [x for x in value if isinstance(x, str)]
    return []


def pattern_list(value) -> list[Pattern]:
    return [Pattern(x) for x in string_list(value)]


def named_patterns(value) -> list[tuple[str, Pattern]]:
    if not isinstance(value, dict):
        return []
    out: list[tuple[str, Pattern]] = []
    for key, val in value.items():
        if isinstance(val, str):
            out.append((key, Pattern(val)))
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    out.append((key, Pattern(item)))
        elif val is None:
            out.append((key, Pattern("")))
    return out


def parse_relations(value) -> list[Relation]:
    rels = []
    for raw in string_list(value):
        name, version, confidence = parse_relation(raw)
        rels.append(Relation(name, version, confidence))
    return rels


def parse_dns(value) -> list[tuple[str, list[Pattern]]]:
    if not isinstance(value, dict):
        return []
    return [(key.upper(), pattern_list(val)) for key, val in value.items()]


def parse_dom(value) -> list[DomRule]:
    if isinstance(value, str):
        return [DomRule(selector=value)]
    if isinstance(value, list):
        return [DomRule(selector=x) for x in value if isinstance(x, str)]
    if not isinstance(value, dict):
        return []
    rules = []
    for selector, spec in value.items():
        rule = DomRule(selector=selector)
        if isinstance(spec, dict):
            if isinstance(spec.get("exists"), str):
                rule.exists = Pattern(spec["exists"])
            if isinstance(spec.get("text"), str):
                rule.text = Pattern(spec["text"])
            attrs = spec.get("attributes")
            if isinstance(attrs, dict):
                for attr, pat in attrs.items():
                    if isinstance(pat, str):
                        rule.attributes.append((attr, Pattern(pat)))
            has_properties = "properties" in spec
            rule.runtime_only = has_properties and rule.exists is None and rule.text is None and not rule.attributes
        elif isinstance(spec, str):
            rule.exists = Pattern(spec)
        rules.append(rule)
    return rules
