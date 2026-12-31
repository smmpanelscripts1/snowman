from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from .console import Theme
from .scan import ScanData


def build_report(data: ScanData, techs: list[dict]) -> dict:
    return {
        "tool": "snowman",
        "target": data.input_url,
        "final_url": data.final_url,
        "status": data.status,
        "title": data.title,
        "lang": data.lang,
        "ips": data.ips,
        "dns": data.dns,
        "tls": data.tls,
        "headers": data.headers,
        "cookies": data.cookies,
        "meta": data.meta,
        "scripts": data.scripts,
        "styles": data.styles,
        "wordpress_plugins": data.wordpress_plugins,
        "wordpress_themes": data.wordpress_themes,
        "favicon": data.favicon,
        "security_headers": data.security_headers,
        "comments": data.comments,
        "robots": data.robots,
        "technologies": techs,
    }


def write_json(path: str | None, data: ScanData, techs: list[dict]) -> str:
    payload = json.dumps(build_report(data, techs), indent=2, ensure_ascii=False)
    if path:
        Path(path).write_text(payload, encoding="utf-8")
    return payload


def print_human(theme: Theme, data: ScanData, techs: list[dict], db_len: int) -> None:
    print(f"{theme.pink('target')}  {theme.white(data.input_url)}")
    print(f"{theme.violet('final')}   {theme.white(data.final_url)}")
    print(
        f"{theme.blue('status')}  {theme.white(str(data.status))}    "
        f"{theme.blue('prints')}  {theme.dim(f'{db_len} technologies in database')}"
    )
    if data.title:
        print(f"{theme.cyan('title')}   {theme.white(data.title)}")
    if data.lang:
        print(f"{theme.cyan('lang')}    {theme.white(data.lang)}")
    if data.ips:
        print(f"{theme.cyan('ips')}     {theme.white(', '.join(data.ips))}")

    section(theme, "technologies")
    if not techs:
        print(f"  {theme.dim('no fingerprint matched')}")
    else:
        grouped: dict[str, list[dict]] = defaultdict(list)
        for tech in techs:
            grouped[(tech["categories"] or ["Other"])[0]].append(tech)
        for cat, items in grouped.items():
            print(f"  {theme.violet(cat)}")
            for tech in items:
                ver = f" {tech['version']}" if tech.get("version") else ""
                print(f"    {theme.white(tech['name'])}{theme.cyan(ver)}  {theme.dim(str(tech['confidence']) + '%')}")
                if tech.get("evidence"):
                    print(f"      {theme.dim(tech['evidence'][0])}")

    section(theme, "stack clues")
    kv_list(theme, "wordpress plugins", format_named(data.wordpress_plugins))
    kv_list(theme, "wordpress themes", format_named(data.wordpress_themes))

    section(theme, "javascript")
    if not data.scripts:
        print(f"  {theme.dim('no external scripts found')}")
    for script in data.scripts:
        hint = f"  [{', '.join(script['version_hints'])}]" if script.get("version_hints") else ""
        print(f"  {theme.white(script['url'])}{theme.cyan(hint)}")

    section(theme, "stylesheets")
    if not data.styles:
        print(f"  {theme.dim('no stylesheets found')}")
    for style in data.styles:
        hint = f"  [{', '.join(style['version_hints'])}]" if style.get("version_hints") else ""
        print(f"  {theme.white(style['url'])}{theme.cyan(hint)}")

    section(theme, "headers")
    for name, values in data.headers.items():
        for value in values:
            print(f"  {theme.blue(name)}: {theme.white(value)}")

    section(theme, "cookies")
    if not data.cookies:
        print(f"  {theme.dim('none')}")
    for cookie in data.cookies:
        flags = f"  ({'; '.join(cookie.get('flags') or [])})" if cookie.get("flags") else ""
        print(f"  {theme.white(cookie['name'])}={theme.dim(cookie.get('value_preview', ''))}{theme.dim(flags)}")

    section(theme, "meta")
    if not data.meta:
        print(f"  {theme.dim('none')}")
    for key, values in data.meta.items():
        for value in values:
            print(f"  {theme.blue(key)}: {theme.white(value)}")

    section(theme, "security headers")
    for item in data.security_headers:
        if item["present"]:
            print(f"  {theme.green('present')}  {theme.white(item['name'])}")
        else:
            print(f"  {theme.yellow('missing')}  {theme.dim(item['name'])}")

    if data.tls:
        section(theme, "tls")
        for key in ("protocol", "cipher", "subject", "issuer", "not_after"):
            if data.tls.get(key):
                print(f"  {key:<8} {theme.white(str(data.tls[key]))}")

    section(theme, "dns")
    for label, key in (("A", "a"), ("AAAA", "aaaa"), ("CNAME", "cname"), ("MX", "mx"), ("NS", "ns"), ("TXT", "txt")):
        values = data.dns.get(key) or []
        if values:
            print(f"  {theme.blue(label):<6} {theme.white(', '.join(values))}")

    if data.favicon:
        section(theme, "favicon")
        print(f"  url     {theme.white(data.favicon['url'])}")
        print(f"  mmh3    {theme.white(str(data.favicon['mmh3']))}")
        print(f"  sha256  {theme.dim(data.favicon['sha256'])}")
        print(f"  bytes   {theme.white(str(data.favicon['bytes']))}")

    if data.robots.strip():
        section(theme, "robots.txt")
        for line in data.robots.splitlines()[:30]:
            print(f"  {theme.dim(line)}")

    if data.comments:
        section(theme, "html comments")
        for comment in data.comments[:12]:
            print(f"  {theme.dim(comment)}")

    print()
    print(theme.dim(f"snowman extracted {len(techs)} technologies from {data.final_url}"))


def section(theme: Theme, title: str) -> None:
    print()
    print(theme.pink(f"▸ {title}"))


def kv_list(theme: Theme, title: str, items: list[str]) -> None:
    if not items:
        return
    print(f"  {theme.violet(title)}")
    for item in items:
        print(f"    {theme.white(item)}")


def format_named(items: list[dict]) -> list[str]:
    out = []
    for item in items:
        if item.get("version"):
            out.append(f"{item['name']} {item['version']}")
        else:
            out.append(item["name"])
    return out
