from __future__ import annotations

import re
from dataclasses import dataclass, field

import threading
from concurrent.futures import ThreadPoolExecutor

from bs4 import BeautifulSoup

from .db import Database, DomRule, Technology
from .pattern import MatchHit, Pattern
from .scan import ScanData

GENERIC_JS = {"core", "app", "root", "main", "data", "name", "version", "config"}
VER_RE = re.compile(r"(?i)[?&](?:ver|version)=([0-9][0-9A-Za-z._-]*)")
SOUP_LOCK = threading.Lock()


@dataclass
class Acc:
    confidence: int = 0
    versions: set[str] = field(default_factory=set)
    evidence: list[str] = field(default_factory=list)
    version_hits: list[tuple[str, int, str]] = field(default_factory=list)
    implied_only: bool = False


def detect(db: Database, data: ScanData, threads: int = 32) -> list[dict]:
    soup = BeautifulSoup(data.html, "html.parser")
    found: dict[str, Acc] = {}
    by_name = {tech.name: tech for tech in db.technologies}

    def work(tech: Technology) -> tuple[str, Acc]:
        return tech.name, match_technology(tech, data, soup)

    workers = max(1, threads)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for name, acc in pool.map(work, db.technologies):
            if acc.confidence or acc.evidence:
                found[name] = acc

    apply_requires(db, found)
    apply_implies(db, found)
    apply_excludes(db, found)
    apply_requires(db, found)
    apply_inventory_versions(found, data)

    out = []
    for name, acc in found.items():
        tech = by_name.get(name)
        if not tech:
            continue
        version, version_confidence, version_source = pick_version_hit(acc)
        source = "implied" if acc.implied_only else "observed"
        out.append(
            {
                "name": name,
                "version": version,
                "version_confidence": version_confidence,
                "version_source": version_source,
                "source": source,
                "confidence": min(100, acc.confidence),
                "categories": [db.category_name(cid) for cid in tech.cats],
                "website": tech.website,
                "cpe": tech.cpe,
                "description": tech.description,
                "evidence": unique_keep(acc.evidence, 8),
            }
        )
    out.sort(key=lambda t: ((t["categories"] or ["Other"])[0], -t["confidence"], t["name"].lower()))
    return out


def match_technology(tech: Technology, data: ScanData, soup: BeautifulSoup) -> Acc:
    acc = Acc()

    for name, pattern in tech.headers:
        for value in data.header_values(name):
            consider(acc, pattern, value, f"header:{name}={value}")

    cookies = data.cookie_map()
    for name, pattern in tech.cookies:
        value = cookies.get(name.lower())
        if value is not None:
            consider(acc, pattern, value, f"cookie:{name}")

    for name, pattern in tech.meta:
        for value in data.meta.get(name.lower(), []):
            consider(acc, pattern, value, f"meta:{name}={value}")

    for pattern in tech.html:
        consider(acc, pattern, data.html, "html")
    for pattern in tech.text:
        consider(acc, pattern, data.text, "text")
    for pattern in tech.css:
        consider(acc, pattern, data.css_haystack(), "css")
    for pattern in tech.url:
        consider(acc, pattern, data.final_url, f"url:{data.final_url}")
    if data.robots:
        for pattern in tech.robots:
            consider(acc, pattern, data.robots, "robots.txt")

    script_urls = data.script_urls()
    for pattern in tech.script_src:
        for src in script_urls:
            hit = pattern.is_match(src)
            if not hit:
                continue
            if not hit.version:
                match = VER_RE.search(src)
                if match:
                    hit.version = match.group(1)
            add_hit(acc, hit, f"scriptSrc:{src}")

    js = data.js_haystack()
    for pattern in tech.scripts:
        consider(acc, pattern, js, "scripts")
        consider(acc, pattern, data.html, "scripts/html")
        for src in script_urls:
            consider(acc, pattern, src, f"scripts:{src}")
    for pattern in tech.xhr:
        consider(acc, pattern, data.html, "xhr/html")
        consider(acc, pattern, js, "xhr/js")

    for prop, pattern in tech.js:
        if js_property_present(js, prop):
            consider(acc, pattern, js, f"js:{prop}")

    for rule in tech.dom:
        match_dom(acc, rule, soup)

    if tech.cert_issuer and data.tls and data.tls.get("issuer"):
        consider(acc, tech.cert_issuer, data.tls["issuer"], f"certIssuer:{data.tls['issuer']}")

    dns_map = {
        "A": data.dns.get("a", []),
        "AAAA": data.dns.get("aaaa", []),
        "CNAME": data.dns.get("cname", []),
        "MX": data.dns.get("mx", []),
        "NS": data.dns.get("ns", []),
        "TXT": data.dns.get("txt", []),
    }
    for rtype, patterns in tech.dns:
        for pattern in patterns:
            for value in dns_map.get(rtype, []):
                consider(acc, pattern, value, f"dns:{rtype}={value}")

    for path, pattern in tech.probe:
        body = data.extra_bodies.get(path)
        if body:
            consider(acc, pattern, body, f"probe:{path}")

    return acc


def consider(acc: Acc, pattern: Pattern, haystack: str, evidence: str) -> None:
    hit = pattern.is_match(haystack)
    if hit:
        add_hit(acc, hit, evidence)


def add_hit(acc: Acc, hit: MatchHit, evidence: str) -> None:
    acc.confidence += hit.confidence
    acc.implied_only = False
    if hit.version:
        note_version(acc, hit.version, version_confidence_for(evidence, hit.version), version_source_for(evidence))
    if len(acc.evidence) < 12 and evidence not in acc.evidence:
        acc.evidence.append(evidence)


def note_version(acc: Acc, version: str, confidence: int, source: str) -> None:
    version = (version or "").strip()
    if not version:
        return
    acc.versions.add(version)
    acc.version_hits.append((version, confidence, source))


def version_source_for(evidence: str) -> str:
    if evidence.startswith("header:"):
        return "header"
    if evidence.startswith("meta:"):
        return "meta"
    if evidence.startswith("scriptSrc:"):
        return "asset-query" if "?ver=" in evidence or "version=" in evidence.lower() else "script-src"
    if evidence.startswith("probe:"):
        return "probe"
    if evidence.startswith("implied by "):
        return "implied"
    return "fingerprint"


def version_confidence_for(evidence: str, version: str) -> int:
    source = version_source_for(evidence)
    scores = {
        "header": 88,
        "meta": 86,
        "probe": 84,
        "script-src": 74,
        "asset-query": 60,
        "fingerprint": 72,
        "implied": 20,
    }
    score = scores.get(source, 70)
    if version.count(".") >= 2:
        score = min(100, score + 4)
    return score


def match_dom(acc: Acc, rule: DomRule, soup: BeautifulSoup) -> None:
    if rule.runtime_only:
        return
    try:
        with SOUP_LOCK:
            nodes = list(soup.select(rule.selector))
    except Exception:
        return
    for node in nodes:
        if rule.exists and rule.exists.is_match("true") is None and rule.exists.is_match("") is None:
            if rule.exists.is_match(node.get_text(" ", strip=True)) is None:
                continue
        if rule.text:
            hit = rule.text.is_match(node.get_text(" ", strip=True))
            if not hit:
                continue
            add_hit(acc, hit, f"dom:{rule.selector} text")
        attr_ok = not rule.attributes
        for attr, pattern in rule.attributes:
            value = node.get(attr)
            if value is None:
                continue
            if isinstance(value, list):
                value = " ".join(value)
            hit = pattern.is_match(str(value))
            if hit:
                attr_ok = True
                add_hit(acc, hit, f"dom:{rule.selector}[{attr}]")
        if not rule.attributes and rule.text is None:
            add_hit(acc, MatchHit(None, 100), f"dom:{rule.selector}")
        if acc.confidence:
            break


def js_property_present(haystack: str, prop: str) -> bool:
    if "." in prop:
        return prop in haystack
    if len(prop) < 4 or prop.lower() in GENERIC_JS:
        return False
    return identifier_present(haystack, prop)


def identifier_present(haystack: str, ident: str) -> bool:
    pattern = re.compile(rf"(?<![A-Za-z0-9_$]){re.escape(ident)}(?![A-Za-z0-9_$])", re.I)
    return pattern.search(haystack) is not None


def apply_requires(db: Database, found: dict[str, Acc]) -> None:
    changed = True
    by_name = {t.name: t for t in db.technologies}
    while changed:
        changed = False
        names = set(found)
        cats = {cid for name in names if name in by_name for cid in by_name[name].cats}
        drop = []
        for name in names:
            tech = by_name.get(name)
            if not tech:
                continue
            missing_req = any(req not in names for req in tech.requires)
            missing_cat = bool(tech.requires_category) and all(cid not in cats for cid in tech.requires_category)
            if missing_req or missing_cat:
                drop.append(name)
        for name in drop:
            if found.pop(name, None) is not None:
                changed = True


def apply_implies(db: Database, found: dict[str, Acc]) -> None:
    by_name = {t.name: t for t in db.technologies}
    changed = True
    while changed:
        changed = False
        snapshot = list(found.items())
        for name, acc in snapshot:
            tech = by_name.get(name)
            if not tech:
                continue
            for rel in tech.implies:
                created = rel.name not in found
                if created:
                    found[rel.name] = Acc(implied_only=True)
                    changed = True
                entry = found[rel.name]
                before = entry.confidence
                entry.confidence = max(entry.confidence, min(rel.confidence, min(100, acc.confidence)))
                if rel.version:
                    note_version(entry, rel.version, 20, "implied")
                if len(entry.evidence) < 8:
                    entry.evidence.append(f"implied by {name}")
                if created:
                    entry.implied_only = True
                if entry.confidence != before:
                    changed = True


def apply_excludes(db: Database, found: dict[str, Acc]) -> None:
    by_name = {t.name: t for t in db.technologies}
    drop = set()
    for name in list(found):
        tech = by_name.get(name)
        if tech:
            drop.update(tech.excludes)
    for name in drop:
        found.pop(name, None)


def pick_version(versions: set[str]) -> str | None:
    if not versions:
        return None
    return max(versions, key=lambda v: (v.count("."), len(v)))


def pick_version_hit(acc: Acc) -> tuple[str | None, int | None, str | None]:
    if not acc.version_hits:
        version = pick_version(acc.versions)
        return version, (40 if version else None), ("fingerprint" if version else None)
    best = max(acc.version_hits, key=lambda item: (item[1], item[0].count("."), len(item[0])))
    return best[0], best[1], best[2]


def slug_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (value or "").lower()).strip("-")


def compact_name(value: str) -> str:
    return slug_name(value).replace("-", "")


def find_acc(found: dict[str, Acc], name: str) -> Acc | None:
    wanted = slug_name(name)
    compact = compact_name(name)
    for tech_name, acc in found.items():
        if slug_name(tech_name) == wanted or compact_name(tech_name) == compact:
            return acc
    return None


def apply_inventory_versions(found: dict[str, Acc], data: ScanData) -> None:
    by_slug = {slug_name(name): acc for name, acc in found.items()}
    for name, acc in found.items():
        by_slug.setdefault(compact_name(name), acc)

    for item in data.wordpress_plugins + data.wordpress_themes:
        acc = find_acc(found, item.get("name") or "")
        if not acc or not item.get("version"):
            continue
        source = item.get("version_source") or "wordpress"
        confidence = int(item.get("version_confidence") or 80)
        note_version(acc, str(item["version"]), confidence, source)
        evidence = f"{source}:{item['name']}={item['version']}"
        if evidence not in acc.evidence:
            acc.evidence.append(evidence)
        acc.implied_only = False

    for script in data.scripts:
        hits = script.get("banner_hits") or []
        url = script.get("url") or ""
        for hit in hits:
            product = slug_name(hit.get("product") or "")
            version = str(hit.get("version") or "")
            if not product or not re.fullmatch(r"\d+\.\d+(?:\.\d+){0,3}", version):
                continue
            acc = find_acc(found, product)
            if not acc:
                continue
            note_version(acc, version, 95, "js-banner")
            evidence = f"js-banner:{url}={version}"
            if evidence not in acc.evidence:
                acc.evidence.append(evidence)
            acc.implied_only = False


def unique_keep(items: list[str], limit: int) -> list[str]:
    seen = set()
    out = []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        out.append(item)
        if len(out) >= limit:
            break
    return out
