from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

import dns.resolver
import requests
from bs4 import BeautifulSoup

from .hashutil import sha256_hex, shodan_favicon_hash

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Snowman/0.1"
)

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
    "x-xss-protection",
]


@dataclass
class ScanOptions:
    timeout: float = 15
    user_agent: str = DEFAULT_UA
    insecure: bool = False
    deep: bool = False
    max_scripts: int = 16
    max_styles: int = 8
    threads: int = 32
    crawl: bool = True
    max_pages: int = 8


@dataclass
class ScanData:
    input_url: str = ""
    final_url: str = ""
    status: int = 0
    headers: dict[str, list[str]] = field(default_factory=dict)
    cookies: list[dict[str, Any]] = field(default_factory=list)
    html: str = ""
    text: str = ""
    title: str | None = None
    lang: str | None = None
    meta: dict[str, list[str]] = field(default_factory=dict)
    comments: list[str] = field(default_factory=list)
    scripts: list[dict[str, Any]] = field(default_factory=list)
    styles: list[dict[str, Any]] = field(default_factory=list)
    inline_scripts: str = ""
    inline_styles: str = ""
    downloaded_js: str = ""
    downloaded_css: str = ""
    robots: str = ""
    sitemap: str = ""
    security_txt: str = ""
    extra_bodies: dict[str, str] = field(default_factory=dict)
    tls: dict[str, Any] | None = None
    dns: dict[str, list[str]] = field(default_factory=lambda: {
        "a": [], "aaaa": [], "cname": [], "mx": [], "ns": [], "txt": []
    })
    favicon: dict[str, Any] | None = None
    wordpress_plugins: list[dict[str, Any]] = field(default_factory=list)
    wordpress_themes: list[dict[str, Any]] = field(default_factory=list)
    security_headers: list[dict[str, Any]] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    pages: list[str] = field(default_factory=list)

    def header_values(self, name: str) -> list[str]:
        return self.headers.get(name.lower(), [])

    def cookie_map(self) -> dict[str, str]:
        return {c["name"].lower(): c.get("value_preview", "") for c in self.cookies}

    def script_urls(self) -> list[str]:
        return [s["url"] for s in self.scripts]

    def js_haystack(self) -> str:
        return f"{self.inline_scripts}\n{self.downloaded_js}"

    def css_haystack(self) -> str:
        return f"{self.inline_styles}\n{self.downloaded_css}"


HOSTNAME_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$"
)
SINGLE_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


class ScanError(RuntimeError):
    """User-facing scan failure."""


def normalize_url(raw: str) -> str:
    return raw if "://" in raw else f"https://{raw}"


def is_plausible_target(raw: str) -> bool:
    value = (raw or "").strip()
    if not value or any(ch.isspace() for ch in value):
        return False

    explicit = "://" in value
    candidate = value if explicit else f"https://{value}"
    parsed = urlparse(candidate)
    if explicit and parsed.scheme not in {"http", "https"}:
        return False
    host = parsed.hostname
    if not host:
        return False
    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        return False

    host_l = host.lower().rstrip(".")
    if host_l == "localhost":
        return True
    try:
        ipaddress.ip_address(host_l)
        return True
    except ValueError:
        pass
    if HOSTNAME_RE.match(host):
        return True
    # Explicit URLs may use a single-label host such as http://intranet.
    return bool(explicit and SINGLE_LABEL_RE.match(host))


def _walk_errors(exc: BaseException):
    seen: set[int] = set()
    stack = [exc]
    while stack:
        cur = stack.pop()
        ident = id(cur)
        if ident in seen:
            continue
        seen.add(ident)
        yield cur
        if cur.__cause__ is not None:
            stack.append(cur.__cause__)
        if cur.__context__ is not None:
            stack.append(cur.__context__)


def describe_request_error(exc: BaseException, url: str) -> str:
    host = urlparse(url).hostname or url
    names = {type(err).__name__ for err in _walk_errors(exc)}
    text = " ".join(str(err) for err in _walk_errors(exc)).lower()

    if (
        "NameResolutionError" in names
        or "gaierror" in names
        or "failed to resolve" in text
        or "getaddrinfo failed" in text
        or "name or service not known" in text
    ):
        return f"could not resolve host {host}"
    if isinstance(exc, requests.exceptions.Timeout) or "timed out" in text or "timeout" in names:
        return f"timed out connecting to {url}"
    if (
        "ConnectionRefusedError" in names
        or "connection refused" in text
        or "actively refused" in text
        or "10061" in text
    ):
        return f"connection refused by {host}"
    if isinstance(exc, requests.exceptions.SSLError) or "ssl" in names:
        return f"TLS error while connecting to {url}"
    if isinstance(exc, requests.exceptions.ConnectionError):
        return f"could not connect to {host}"
    return f"could not fetch {url}"


def make_session(opts: ScanOptions) -> requests.Session:
    session = requests.Session()
    session.headers.update({"User-Agent": opts.user_agent})
    session.verify = not opts.insecure
    adapter = requests.adapters.HTTPAdapter(
        pool_connections=max(opts.threads, 8),
        pool_maxsize=max(opts.threads, 8),
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def fetch_home(session: requests.Session, start: str, opts: ScanOptions) -> tuple[str, requests.Response, str | None]:
    try:
        return start, session.get(start, timeout=opts.timeout, allow_redirects=True), None
    except requests.exceptions.SSLError as exc:
        if start.startswith("https://"):
            fallback = "http://" + start[len("https://") :]
            try:
                resp = session.get(fallback, timeout=opts.timeout, allow_redirects=True)
                note = f"{start} did not speak HTTPS, continued over HTTP: {fallback}"
                return fallback, resp, note
            except requests.RequestException:
                raise ScanError(
                    f"{start} has no HTTPS. This address may be plain HTTP: {fallback}"
                ) from exc
        raise ScanError(describe_request_error(exc, start)) from exc
    except requests.RequestException as exc:
        raise ScanError(describe_request_error(exc, start)) from exc


def scan_target(target: str, opts: ScanOptions, probe_paths: list[str]) -> ScanData:
    start = normalize_url(target)
    session = make_session(opts)

    data = ScanData(input_url=start)
    used_url, resp, note = fetch_home(session, start, opts)
    if note:
        data.notes.append(note)
        data.input_url = used_url
    data.final_url = resp.url
    data.status = resp.status_code
    data.headers = collect_headers(resp)
    data.cookies = collect_cookies(resp)
    data.html = resp.text[:5_000_000]
    parse_html(data)
    data.pages = [data.final_url]
    if opts.crawl:
        crawl_site(session, data, opts)

    host = urlparse(data.final_url).hostname or ""
    data.dns = lookup_dns(host)
    data.ips = data.dns["a"] + data.dns["aaaa"]
    if urlparse(data.final_url).scheme == "https":
        data.tls = inspect_tls(data.final_url, opts)

    fetch_side_files(session, data, opts)
    download_assets(session, data, opts)
    extract_wordpress(data)
    enrich_wordpress_versions(session, data, opts)
    data.security_headers = [
        {
            "name": name,
            "present": bool(data.header_values(name)),
            "value": (data.header_values(name) or [None])[0],
        }
        for name in SECURITY_HEADERS
    ]

    probes = default_probes(data)
    if opts.deep:
        probes.extend(probe_paths)

    def probe_one(path: str) -> tuple[str, str] | None:
        local = make_session(opts)
        try:
            probed = local.get(urljoin(data.final_url, path), timeout=opts.timeout)
            if probed.ok and probed.text:
                return path, probed.text[:1_000_000]
        except requests.RequestException:
            return None
        return None

    workers = max(1, opts.threads)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(probe_one, path) for path in sorted(set(probes))]
        for fut in as_completed(futures):
            result = fut.result()
            if result:
                data.extra_bodies[result[0]] = result[1]
    return data


def collect_headers(resp: requests.Response) -> dict[str, list[str]]:
    headers: dict[str, list[str]] = {}
    for key, value in resp.headers.items():
        headers.setdefault(key.lower(), []).append(value)
    return headers


def collect_cookies(resp: requests.Response) -> list[dict[str, Any]]:
    cookies = []
    raw_headers = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw.headers, "getlist") else []
    if not raw_headers:
        raw = resp.headers.get("Set-Cookie")
        raw_headers = [raw] if raw else []
    # requests merges cookies; prefer cookie jar plus flags when possible
    for cookie in resp.cookies:
        preview = cookie.value[:48] + ("…" if len(cookie.value) > 48 else "")
        flags = []
        if cookie.path:
            flags.append(f"Path={cookie.path}")
        cookies.append({"name": cookie.name, "value_preview": preview, "flags": flags})
    if cookies:
        return cookies
    for raw in raw_headers:
        pair = raw.split(";", 1)[0]
        if "=" not in pair:
            continue
        name, value = pair.split("=", 1)
        cookies.append({"name": name.strip(), "value_preview": value.strip()[:48], "flags": []})
    return cookies


def parse_html(data: ScanData) -> None:
    soup = BeautifulSoup(data.html, "html.parser")
    if soup.title and soup.title.string:
        data.title = soup.title.string.strip()
    html_tag = soup.find("html")
    if html_tag and html_tag.get("lang"):
        data.lang = html_tag.get("lang")

    for meta in soup.find_all("meta"):
        key = meta.get("name") or meta.get("property") or meta.get("http-equiv") or ""
        key = str(key).strip().lower()
        content = meta.get("content")
        if key and content:
            data.meta.setdefault(key, []).append(str(content))

    for script in soup.find_all("script"):
        src = script.get("src")
        if src:
            data.scripts.append({"url": src, "kind": "script", "version_hints": version_hints(src), "banner_versions": [], "banner_hits": []})
        elif script.string:
            data.inline_scripts += script.string + "\n"

    for link in soup.find_all("link", href=True):
        rel = " ".join(link.get("rel") or []).lower()
        href = link.get("href") or ""
        if "stylesheet" in rel or href.endswith(".css") or ".css?" in href:
            data.styles.append({"url": href, "kind": "style", "version_hints": version_hints(href)})

    for style in soup.find_all("style"):
        if style.string:
            data.inline_styles += style.string + "\n"

    data.text = soup.get_text(" ", strip=True)
    data.comments = extract_comments(data.html)


def extract_comments(html: str) -> list[str]:
    comments = []
    for match in re.finditer(r"<!--(.*?)-->", html, re.DOTALL):
        text = match.group(1).strip()
        if text and len(text) < 300:
            comments.append(text)
        if len(comments) >= 40:
            break
    return comments


def version_hints(url: str) -> list[str]:
    hints = set()
    for match in re.finditer(r"(?i)(?:ver|version|v)=([0-9][0-9A-Za-z._-]*)", url):
        hints.add(match.group(1))
    for match in re.finditer(r"(?i)(?:^|[^0-9])(\d+\.\d+(?:\.\d+){0,3})(?:[^0-9]|$)", url):
        hints.add(match.group(1))
    return sorted(hints)


def fetch_side_files(session: requests.Session, data: ScanData, opts: ScanOptions) -> None:
    data.robots = fetch_text(session, urljoin(data.final_url, "/robots.txt"), opts)
    data.sitemap = fetch_text(session, urljoin(data.final_url, "/sitemap.xml"), opts)[:20_000]
    data.security_txt = fetch_text(session, urljoin(data.final_url, "/.well-known/security.txt"), opts)

    favicon_url = urljoin(data.final_url, "/favicon.ico")
    soup = BeautifulSoup(data.html, "html.parser")
    for link in soup.find_all("link", href=True):
        rel = " ".join(link.get("rel") or []).lower()
        if "icon" in rel:
            favicon_url = urljoin(data.final_url, link["href"])
            break
    try:
        resp = session.get(favicon_url, timeout=opts.timeout)
        if resp.ok and resp.content and len(resp.content) < 1_000_000:
            data.favicon = {
                "url": favicon_url,
                "bytes": len(resp.content),
                "mmh3": shodan_favicon_hash(resp.content),
                "sha256": sha256_hex(resp.content),
            }
    except requests.RequestException:
        pass


def fetch_text(session: requests.Session, url: str, opts: ScanOptions) -> str:
    try:
        resp = session.get(url, timeout=opts.timeout)
        if resp.ok:
            return resp.text
    except requests.RequestException:
        return ""
    return ""


def download_assets(session: requests.Session, data: ScanData, opts: ScanOptions) -> None:
    lock = threading.Lock()
    workers = max(1, opts.threads)

    def fetch_script(script: dict[str, Any]) -> None:
        local = make_session(opts)
        text = fetch_text(local, urljoin(data.final_url, script["url"]), opts)
        if not text:
            return
        banners = mine_js_banners(text)
        with lock:
            script["banner_hits"] = banners
            script["banner_versions"] = [item["version"] for item in banners]
            for hint in script["banner_versions"] + mine_js_versions(text):
                if hint not in script["version_hints"]:
                    script["version_hints"].append(hint)
            data.downloaded_js += text + "\n"

    def fetch_style(style: dict[str, Any]) -> None:
        local = make_session(opts)
        text = fetch_text(local, urljoin(data.final_url, style["url"]), opts)
        if text:
            with lock:
                data.downloaded_css += text + "\n"

    with ThreadPoolExecutor(max_workers=workers) as pool:
        script_limit = max(opts.max_scripts, 24) if opts.crawl else opts.max_scripts
        style_limit = max(opts.max_styles, 12) if opts.crawl else opts.max_styles
        list(pool.map(fetch_script, data.scripts[:script_limit]))
        list(pool.map(fetch_style, data.styles[:style_limit]))


JS_BANNERS = [
    ("jquery", r"(?i)jquery(?:\.js)?\s+v?(\d+\.\d+\.\d+)"),
    ("bootstrap", r"(?i)bootstrap\s+v?(\d+\.\d+\.\d+)"),
    ("woocommerce", r"(?i)woocommerce\s+v?(\d+\.\d+\.\d+)"),
    ("contact-form-7", r"(?i)contact form 7\s+v?(\d+\.\d+\.\d+)"),
    ("react", r"(?i)react(?:\.production)?(?:\.min)?\.js.*?(\d+\.\d+\.\d+)"),
    ("vue", r"(?i)vue(?:\.runtime)?(?:\.global)?(?:\.prod)?.*?(\d+\.\d+\.\d+)"),
]


def mine_js_banners(js: str) -> list[dict[str, str]]:
    found = []
    sample = js[:80_000]
    for product, pat in JS_BANNERS:
        match = re.search(pat, sample)
        if match:
            found.append({"product": product, "version": match.group(1)})
    return found


def mine_js_versions(js: str) -> list[str]:
    return [item["version"] for item in mine_js_banners(js)]


def extract_wordpress(data: ScanData) -> None:
    hay = f"{data.html}\n{data.downloaded_js}"
    plugins = {name: None for name in re.findall(r"/wp-content/plugins/([A-Za-z0-9_-]+)/", hay)}
    themes = {name: None for name in re.findall(r"/wp-content/themes/([A-Za-z0-9_-]+)/", hay)}
    for name, ver in re.findall(r"/wp-content/plugins/([A-Za-z0-9_-]+)/[^\"' ]+\?ver=([0-9.]+)", hay, re.I):
        plugins[name] = ver
    for name, ver in re.findall(r"/wp-content/themes/([A-Za-z0-9_-]+)/[^\"' ]+\?ver=([0-9.]+)", hay, re.I):
        themes[name] = ver
    data.wordpress_plugins = [
        {
            "name": n,
            "version": v,
            "version_source": "asset-query" if v else None,
            "version_confidence": 60 if v else None,
        }
        for n, v in sorted(plugins.items())
    ]
    data.wordpress_themes = [
        {
            "name": n,
            "version": v,
            "version_source": "asset-query" if v else None,
            "version_confidence": 60 if v else None,
        }
        for n, v in sorted(themes.items())
    ]


SKIP_CRAWL_EXT = {
    ".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".ico", ".css", ".js",
    ".woff", ".woff2", ".ttf", ".map", ".pdf", ".zip", ".mp4", ".webm",
}


def origin_key(url: str) -> tuple[str, str, int]:
    parsed = urlparse(url)
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    return scheme, host, port


def normalize_page_url(url: str) -> str:
    parsed = urlparse(url)
    path = parsed.path or "/"
    return urlunparse((parsed.scheme, parsed.netloc, path, "", parsed.query, ""))


def crawl_site(session: requests.Session, data: ScanData, opts: ScanOptions) -> None:
    limit = max(1, opts.max_pages)
    seen = {normalize_page_url(data.final_url)}
    queue = collect_links(data.final_url, data.html)
    origin = origin_key(data.final_url)

    while queue and len(data.pages) < limit:
        url = queue.pop(0)
        key = normalize_page_url(url)
        if key in seen:
            continue
        seen.add(key)
        if origin_key(url) != origin:
            continue
        try:
            resp = session.get(url, timeout=opts.timeout, allow_redirects=True)
        except requests.RequestException:
            continue
        if not resp.ok or not resp.text:
            continue
        final = resp.url
        if origin_key(final) != origin:
            continue
        content_type = (resp.headers.get("Content-Type") or "").lower()
        if "html" not in content_type and "<html" not in resp.text[:400].lower():
            continue
        html = resp.text[:1_500_000]
        merge_page(data, html, final)
        data.pages.append(final)
        for link in collect_links(final, html):
            if normalize_page_url(link) not in seen:
                queue.append(link)


def collect_links(base: str, html: str) -> list[str]:
    soup = BeautifulSoup(html, "html.parser")
    links = []
    origin = origin_key(base)
    for tag in soup.find_all("a", href=True):
        href = str(tag.get("href") or "").strip()
        if not href or href.startswith(("mailto:", "tel:", "javascript:", "#")):
            continue
        absolute = urljoin(base, href)
        parsed = urlparse(absolute)
        if parsed.scheme not in {"http", "https"}:
            continue
        if origin_key(absolute) != origin:
            continue
        ext = Path_suffix(parsed.path)
        if ext in SKIP_CRAWL_EXT:
            continue
        links.append(normalize_page_url(absolute))
    return links


def Path_suffix(path: str) -> str:
    name = (path or "").rsplit("/", 1)[-1]
    if "." not in name:
        return ""
    return "." + name.rsplit(".", 1)[-1].lower()


def merge_page(data: ScanData, html: str, page_url: str) -> None:
    data.html += f"\n<!-- snowman-page:{page_url} -->\n" + html
    soup = BeautifulSoup(html, "html.parser")
    seen_scripts = {item["url"] for item in data.scripts}
    seen_styles = {item["url"] for item in data.styles}

    for script in soup.find_all("script"):
        src = script.get("src")
        if src and src not in seen_scripts:
            data.scripts.append({"url": src, "kind": "script", "version_hints": version_hints(src), "banner_versions": [], "banner_hits": []})
            seen_scripts.add(src)
        elif script.string:
            data.inline_scripts += script.string + "\n"

    for link in soup.find_all("link", href=True):
        rel = " ".join(link.get("rel") or []).lower()
        href = link.get("href") or ""
        if ("stylesheet" in rel or href.endswith(".css") or ".css?" in href) and href not in seen_styles:
            data.styles.append({"url": href, "kind": "style", "version_hints": version_hints(href)})
            seen_styles.add(href)

    for meta in soup.find_all("meta"):
        key = meta.get("name") or meta.get("property") or meta.get("http-equiv") or ""
        key = str(key).strip().lower()
        content = meta.get("content")
        if key and content:
            values = data.meta.setdefault(key, [])
            text = str(content)
            if text not in values:
                values.append(text)

    data.text += " " + soup.get_text(" ", strip=True)
    for comment in extract_comments(html):
        if comment not in data.comments:
            data.comments.append(comment)


def enrich_wordpress_versions(session: requests.Session, data: ScanData, opts: ScanOptions) -> None:
    for item in data.wordpress_plugins:
        body = fetch_text(session, urljoin(data.final_url, f"/wp-content/plugins/{item['name']}/readme.txt"), opts)
        version = parse_readme_version(body)
        if version:
            item["version"] = version
            item["version_source"] = "readme.txt"
            item["version_confidence"] = 96
    for item in data.wordpress_themes:
        body = fetch_text(session, urljoin(data.final_url, f"/wp-content/themes/{item['name']}/style.css"), opts)
        version = parse_theme_version(body)
        if version:
            item["version"] = version
            item["version_source"] = "style.css"
            item["version_confidence"] = 96


def parse_readme_version(text: str) -> str | None:
    if not text:
        return None
    match = re.search(r"(?im)^stable tag:\s*([0-9][0-9A-Za-z._-]*)", text)
    if match and match.group(1).lower() != "trunk":
        return match.group(1)
    match = re.search(r"(?im)^version:\s*([0-9][0-9A-Za-z._-]*)", text)
    return match.group(1) if match else None


def parse_theme_version(text: str) -> str | None:
    if not text:
        return None
    match = re.search(r"(?im)^version:\s*([0-9][0-9A-Za-z._-]*)", text)
    return match.group(1) if match else None


def default_probes(data: ScanData) -> list[str]:
    probes = ["/humans.txt", "/ads.txt", "/.well-known/ai.txt"]
    html = data.html.lower()
    if "wp-content" in html or "wordpress" in html:
        probes.extend(["/wp-json/", "/feed/", "/wp-login.php", "/readme.html"])
    return probes


def lookup_dns(host: str) -> dict[str, list[str]]:
    info = {"a": [], "aaaa": [], "cname": [], "mx": [], "ns": [], "txt": []}
    if not host:
        return info
    try:
        socket.inet_aton(host)
        info["a"] = [host]
        return info
    except OSError:
        pass
    if host == "127.0.0.1":
        info["a"] = [host]
        return info

    resolver = dns.resolver.Resolver()
    mapping = {
        "a": "A",
        "aaaa": "AAAA",
        "cname": "CNAME",
        "mx": "MX",
        "ns": "NS",
        "txt": "TXT",
    }
    for key, rtype in mapping.items():
        try:
            answers = resolver.resolve(host, rtype)
            if rtype == "MX":
                info[key] = [f"{r.preference} {r.exchange}" for r in answers]
            elif rtype == "TXT":
                info[key] = [b"".join(r.strings).decode("utf-8", "replace") if hasattr(r, "strings") else str(r) for r in answers]
            else:
                info[key] = [str(r).rstrip(".") for r in answers]
        except Exception:
            continue
    if not info["a"]:
        try:
            info["a"] = sorted({item[4][0] for item in socket.getaddrinfo(host, None, socket.AF_INET)})
        except OSError:
            pass
    return info


def inspect_tls(url: str, opts: ScanOptions) -> dict[str, Any] | None:
    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        return None
    port = parsed.port or 443
    ctx = ssl.create_default_context()
    if opts.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=opts.timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                return {
                    "protocol": ssock.version(),
                    "cipher": cipher[0] if cipher else None,
                    "subject": format_name(cert.get("subject")) if cert else None,
                    "issuer": format_name(cert.get("issuer")) if cert else None,
                    "san": [f"{kind}:{value}" for kind, value in cert.get("subjectAltName", [])] if cert else [],
                    "not_before": cert.get("notBefore") if cert else None,
                    "not_after": cert.get("notAfter") if cert else None,
                }
    except Exception:
        return None


def format_name(parts) -> str | None:
    if not parts:
        return None
    flat = []
    for group in parts:
        for key, value in group:
            flat.append(f"{key}={value}")
    return ", ".join(flat)
