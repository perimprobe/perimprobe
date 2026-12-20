from __future__ import annotations

import concurrent.futures
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.parse
from dataclasses import dataclass, field
from typing import Iterable

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

UA = "perimprobe/0.1 (+https://github.com/perimprobe/perimprobe)"
DEFAULT_TIMEOUT = 8
DEFAULT_THREADS = 20

COMMON_SUBDOMAINS = [
    "www", "api", "app", "dev", "staging", "stage", "test", "testing", "qa", "uat",
    "admin", "administrator", "portal", "dashboard", "manage", "manager", "console",
    "internal", "intranet", "corp", "office", "vpn", "remote", "gateway", "proxy",
    "auth", "login", "sso", "oauth", "accounts", "account", "id", "identity",
    "mail", "webmail", "email", "smtp", "imap", "pop", "mx",
    "cdn", "static", "assets", "media", "images", "img", "files", "upload", "uploads",
    "docs", "doc", "wiki", "help", "support", "status", "health", "metrics", "monitor",
    "api-dev", "api-staging", "api-test", "graphql", "gql", "rest", "ws", "websocket",
    "beta", "alpha", "preview", "sandbox", "demo", "old", "new", "legacy", "backup",
]

PRIORITY_PARTS = {
    "www", "api", "app", "dev", "staging", "stage", "test", "qa", "admin",
    "portal", "dashboard", "internal", "vpn", "auth", "login", "sso", "oauth",
    "account", "accounts", "graphql", "gql", "rest", "ws", "debug", "metrics",
    "status", "health", "backup", "old", "legacy", "beta", "alpha", "sandbox",
}

SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("sendgrid_key", re.compile(r"\bSG\.[0-9A-Za-z_-]{16,}\.[0-9A-Za-z_-]{16,}\b")),
    ("twilio_key", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("generic_secret", re.compile(
        r"(?i)\b(api[_-]?key|apikey|secret|token|password|passwd|access[_-]?key|"
        r"client[_-]?secret|auth[_-]?token|private[_-]?key)\b\s*[:=]\s*"
        r"(?:[\"'][^\"']{8,}[\"']|[^\s,;\"']{8,})"
    )),
]

ENDPOINT_RE = re.compile(
    r"[\"']((?:https?://[^\"'\s]+)?/(?:api|v\d+|rest|graphql|gql|auth|oauth|sso|"
    r"admin|internal|user|users|account|accounts|billing|payment|payments|"
    r"upload|uploads|files|file|search|query|webhook|webhooks|ws|socket|sse|"
    r"login|logout|register|signup|password|reset|session|token|config|env|"
    r"health|status|metrics|debug|trace|actuator|swagger|openapi|docs)[^\"'\s]*)[\"']",
    re.I,
)

SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)
LINK_HREF_RE = re.compile(r"<link[^>]+href=[\"']([^\"']+)[\"']", re.I)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
GENERATOR_RE = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", re.I)
URL_ATTR_RE = re.compile(r"(?:href|src|action)=[\"']([^\"']+)[\"']", re.I)
LOC_RE = re.compile(r"<loc>\s*([^<]+?)\s*</loc>", re.I)
HTTP_URL_RE = re.compile(r"https?://[^\s<>\"']+")
SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)


def _which(name: str) -> str | None:
    return shutil.which(name)


def _run(cmd: list[str], timeout: int = 60) -> list[str]:
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           text=True, timeout=timeout)
        return [line.strip() for line in p.stdout.splitlines() if line.strip()]
    except Exception:
        return []


def _crtsh(domain: str, timeout: int = 25) -> set[str]:
    out: set[str] = set()
    try:
        r = requests.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            timeout=timeout,
            headers={"User-Agent": UA},
        )
        r.raise_for_status()
        for row in r.json():
            for name in str(row.get("name_value", "")).splitlines():
                name = name.strip().lower().lstrip("*.")
                if name.endswith(domain):
                    out.add(name)
    except Exception:
        pass
    return out


def _hackertarget(domain: str, timeout: int = 20) -> set[str]:
    try:
        r = requests.get(
            "https://api.hackertarget.com/hostsearch/",
            params={"q": domain},
            timeout=timeout,
            headers={"User-Agent": UA},
        )
        r.raise_for_status()
        hosts = set()
        for line in r.text.splitlines():
            host = line.split(",", 1)[0].strip().lower().lstrip("*.")
            if host.endswith(domain):
                hosts.add(host)
        return hosts
    except Exception:
        return set()


def _otx(domain: str, timeout: int = 20) -> set[str]:
    try:
        r = requests.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(domain)}/passive_dns",
            timeout=timeout,
            headers={"User-Agent": UA},
        )
        r.raise_for_status()
        data = r.json()
        hosts = set()
        for row in data.get("passive_dns", []):
            host = str(row.get("hostname", "")).lower().lstrip("*.")
            if host.endswith(domain):
                hosts.add(host)
        return hosts
    except Exception:
        return set()


def _anubis(domain: str, timeout: int = 20) -> set[str]:
    try:
        r = requests.get(
            f"https://jldc.me/anubis/subdomains/{urllib.parse.quote(domain)}",
            timeout=timeout,
            headers={"User-Agent": UA},
        )
        r.raise_for_status()
        data = r.json()
        if not isinstance(data, list):
            return set()
        return {str(x).lower().lstrip("*.") for x in data if str(x).lower().endswith(domain)}
    except Exception:
        return set()


def _sublist3r_script() -> str:
    val = os.environ.get("PERIMPROBE_SUBLIST3R", "").strip()
    if not val:
        return ""
    if val.lower() in {"1", "true", "yes", "on"}:
        return os.path.expanduser("~/tools/Sublist3r/sublist3r.py")
    return os.path.expanduser(val)


def _sublist3r(domain: str, timeout: int = 180) -> set[str]:
    script = _sublist3r_script()
    if not script or not os.path.exists(script):
        return set()
    fd, out_path = tempfile.mkstemp(prefix="perimprobe-sublist3r-", suffix=".txt")
    os.close(fd)
    lines: list[str] = []
    try:
        subprocess.run(
            [sys.executable, script, "-d", domain, "-o", out_path, "-n"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
        )
        with open(out_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()
    except Exception:
        lines = []
    finally:
        try:
            os.unlink(out_path)
        except OSError:
            pass
    hosts = set()
    for line in lines:
        host = line.strip().lower().lstrip("*.")
        if host.endswith(domain):
            hosts.add(host)
    return hosts


def _urls_to_hosts(urls: Iterable[str], domain: str) -> set[str]:
    hosts = set()
    for url in urls:
        try:
            host = urllib.parse.urlparse(url if "://" in url else f"https://{url}").hostname
        except Exception:
            continue
        if host and host.endswith(domain):
            hosts.add(host.lower())
    return hosts


def discover_subdomains(domain: str, *, use_tools: bool = True, include_common: bool = True) -> dict:
    domain = domain.lower().strip().rstrip(".")
    subs = {domain}
    sources: dict[str, int] = {}

    crt = _crtsh(domain)
    if crt:
        subs.update(crt)
        sources["crt.sh"] = len(crt)

    for name, func in (("hackertarget", _hackertarget), ("otx", _otx), ("anubis", _anubis)):
        found = {x.lower() for x in func(domain) if x.lower().endswith(domain)}
        if found:
            subs.update(found)
            sources[name] = len(found)

    if use_tools:
        if _which("subfinder"):
            found = _run(["subfinder", "-d", domain, "-silent", "-all"], timeout=120)
            found = {x.lower() for x in found if x.lower().endswith(domain)}
            subs.update(found)
            sources["subfinder"] = len(found)
        if _which("assetfinder"):
            found = _run(["assetfinder", "--subs-only", domain], timeout=60)
            found = {x.lower() for x in found if x.lower().endswith(domain)}
            subs.update(found)
            sources["assetfinder"] = len(found)
        if _sublist3r_script():
            found = _sublist3r(domain)
            if found:
                subs.update(found)
                sources["sublist3r"] = len(found)
        if _which("gau"):
            found = _urls_to_hosts(_run(["gau", domain], timeout=120), domain)
            subs.update(found)
            sources["gau"] = len(found)
        if _which("waybackurls"):
            found = _urls_to_hosts(_run(["waybackurls", domain], timeout=120), domain)
            subs.update(found)
            sources["waybackurls"] = len(found)

    common = {f"{name}.{domain}" for name in COMMON_SUBDOMAINS}
    before = len(subs)
    subs.update(common)
    if include_common:
        sources["common_wordlist"] = len(subs) - before

    return {"domain": domain, "subdomains": sorted(subs), "sources": sources}


def resolve_hosts(hosts: Iterable[str], *, threads: int = DEFAULT_THREADS) -> dict[str, list[str]]:
    hosts = list(dict.fromkeys(hosts))
    resolved: dict[str, list[str]] = {}

    def one(host: str):
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
            ips = sorted({info[4][0] for info in infos})
            return host, ips
        except Exception:
            return host, []

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        for host, ips in ex.map(one, hosts):
            if ips:
                resolved[host] = ips
    return resolved


def _dns_records_dnspython(domain: str, *, timeout: int = 5) -> dict[str, list[str]]:
    try:
        import dns.resolver
    except Exception:
        return {}
    records: dict[str, list[str]] = {}
    for key, rtype in {
        "a": "A", "aaaa": "AAAA", "mx": "MX", "txt": "TXT",
        "ns": "NS", "cname": "CNAME", "soa": "SOA",
    }.items():
        try:
            answers = dns.resolver.resolve(domain, rtype, lifetime=timeout)
        except Exception:
            continue
        values = []
        for rdata in answers:
            if rtype == "MX":
                value = f"{rdata.preference} {rdata.exchange}".strip()
            elif rtype == "SOA":
                value = " ".join(str(x) for x in (
                    rdata.mname, rdata.rname, rdata.serial, rdata.refresh,
                    rdata.retry, rdata.expire, rdata.minimum,
                ))
            elif rtype == "TXT":
                raw = getattr(rdata, "strings", None)
                value = b"".join(raw).decode("utf-8", "replace") if raw else str(rdata)
            else:
                value = str(rdata)
            value = re.sub(r"\s+", " ", value).strip().strip('"')
            if not value.endswith(" ."):
                value = value.rstrip(".")
            if value:
                values.append(value[:300])
        if values:
            records[key] = values[:50]
    return records


def dns_records(domain: str, *, timeout: int = 5) -> dict[str, list[str]]:
    records = _dns_records_dnspython(domain, timeout=timeout)
    if records or not _which("dig"):
        return records
    out: dict[str, list[str]] = {}
    for rtype in ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA"):
        lines = _run(
            ["dig", "+short", f"+time={timeout}", "+tries=1", rtype, domain],
            timeout=timeout + 3,
        )
        values = []
        for line in lines:
            value = re.sub(r"\s+", " ", line).strip().strip('"')
            if value:
                values.append(value[:300])
        if values:
            out[rtype.lower()] = values[:50]
    return out


def _title(html: str) -> str:
    m = TITLE_RE.search(html or "")
    if not m:
        return ""
    title = re.sub(r"<[^>]+>", " ", m.group(1))
    return re.sub(r"\s+", " ", title).strip()[:200]


def _generator(html: str) -> str:
    m = GENERATOR_RE.search(html or "")
    return m.group(1).strip()[:120] if m else ""


def _security_headers(headers) -> dict[str, bool]:
    return {name: bool(headers.get(name)) for name in SECURITY_HEADERS}


def _fetch(url: str, timeout: int, allow_redirects: bool = True) -> requests.Response | None:
    try:
        return requests.get(
            url,
            timeout=timeout,
            verify=False,
            allow_redirects=allow_redirects,
            headers={"User-Agent": UA, "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
        )
    except Exception:
        return None


def probe_host(host: str, *, timeout: int = DEFAULT_TIMEOUT) -> dict:
    result = {"host": host, "ips": [], "urls": [], "error": None}
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        r = _fetch(url, timeout)
        if r is None:
            continue
        body = r.text[:1_000_000] if r.text else ""
        security = _security_headers(r.headers)
        entry = {
            "url": url,
            "final_url": r.url,
            "status": r.status_code,
            "title": _title(body),
            "server": r.headers.get("server", ""),
            "content_type": r.headers.get("content-type", ""),
            "content_length": len(r.content or b""),
            "generator": _generator(body),
            "redirect": r.history[0].status_code if r.history else None,
            "security": security,
            "security_missing": [name for name, present in security.items() if not present],
        }
        result["urls"].append(entry)
        result["error"] = None
        break
    if not result["urls"]:
        result["error"] = "no http/https response"
    return result


def probe_hosts(hosts: Iterable[str], *, timeout: int = DEFAULT_TIMEOUT, threads: int = DEFAULT_THREADS) -> list[dict]:
    hosts = list(dict.fromkeys(hosts))
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        results = list(ex.map(lambda h: probe_host(h, timeout=timeout), hosts))
    return results


def _same_host(url: str, base_host: str) -> bool:
    try:
        host = urllib.parse.urlparse(url).hostname or ""
        return host == base_host or host.endswith("." + base_host)
    except Exception:
        return False


def extract_links(html: str, base_url: str, *, same_host_only: bool = True) -> list[str]:
    base_host = urllib.parse.urlparse(base_url).hostname or ""
    links = set()
    for pat in (SCRIPT_SRC_RE, LINK_HREF_RE, URL_ATTR_RE):
        for m in pat.finditer(html or ""):
            url = urllib.parse.urldefrag(urllib.parse.urljoin(base_url, m.group(1))).url
            parsed = urllib.parse.urlparse(url)
            if parsed.scheme and parsed.scheme not in ("http", "https"):
                continue
            if same_host_only and not _same_host(url, base_host):
                continue
            links.add(url)
    return sorted(links)


def _is_js(url: str) -> bool:
    path = urllib.parse.urlparse(url).path.lower()
    return path.endswith((".js", ".mjs", ".cjs")) or "javascript" in path


def _origin(url: str) -> str:
    p = urllib.parse.urlparse(url)
    if p.scheme and p.netloc:
        return f"{p.scheme}://{p.netloc}/"
    return url


def _parse_robots(text: str) -> dict[str, list[str]]:
    out = {"disallow": [], "allow": [], "sitemaps": []}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key in ("disallow", "allow") and value:
            bucket = out[key]
            if value not in bucket and len(bucket) < 150:
                bucket.append(value[:300])
        elif key == "sitemap" and value.startswith("http"):
            if value not in out["sitemaps"] and len(out["sitemaps"]) < 50:
                out["sitemaps"].append(value[:500])
    return out


def _parse_sitemap(text: str, base_url: str) -> set[str]:
    base_host = urllib.parse.urlparse(base_url).hostname or ""
    urls = set()
    for match in LOC_RE.finditer(text or ""):
        urls.add(urllib.parse.urljoin(base_url, match.group(1).strip()))
    for match in HTTP_URL_RE.finditer(text or ""):
        urls.add(match.group(0).rstrip("<>,.;"))
    clean = set()
    for url in urls:
        url = urllib.parse.urldefrag(url).url
        if _same_host(url, base_host):
            clean.add(url)
    return clean


def _well_known(base_url: str, timeout: int) -> dict:
    origin = _origin(base_url)
    out = {
        "robots": {"disallow": [], "allow": [], "sitemaps": []},
        "sitemap_urls": [],
        "security_txt": "",
    }
    sitemap_urls = set()
    for path in ("/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/.well-known/security.txt"):
        r = _fetch(f"{origin}{path.lstrip('/')}", timeout)
        if r is None or r.status_code >= 400:
            continue
        text = r.text[:500_000] if r.text else ""
        if path.endswith("robots.txt"):
            out["robots"] = _parse_robots(text)
        elif "sitemap" in path:
            sitemap_urls.update(_parse_sitemap(text, base_url))
        elif path.endswith("security.txt"):
            out["security_txt"] = text[:2000]
    out["sitemap_urls"] = sorted(sitemap_urls)[:200]
    return out


def _redact(value: str) -> str:
    if len(value) <= 12:
        return value[:2] + "…" + value[-2:]
    return value[:6] + "…" + value[-4:]


def analyze_text(text: str, *, source_url: str = "") -> dict:
    endpoints = sorted({m.group(1) for m in ENDPOINT_RE.finditer(text or "")})
    secrets = []
    for name, pat in SECRET_PATTERNS:
        for m in pat.finditer(text or ""):
            match = m.group(0)
            secrets.append({
                "type": name,
                "match": _redact(match),
                "source": source_url,
            })
    return {"endpoints": endpoints[:200], "secrets": secrets[:100]}


def analyze_js(urls: Iterable[str], *, timeout: int = DEFAULT_TIMEOUT, max_bytes: int = 2_000_000) -> dict:
    aggregate = {"endpoints": set(), "secrets": [], "files": []}
    for url in urls:
        if not _is_js(url):
            continue
        r = _fetch(url, timeout)
        if r is None or r.status_code >= 400:
            continue
        text = r.text[:max_bytes]
        part = analyze_text(text, source_url=url)
        aggregate["endpoints"].update(part["endpoints"])
        aggregate["secrets"].extend(part["secrets"])
        aggregate["files"].append({"url": url, "bytes": len(r.content or b"")})
    aggregate["endpoints"] = sorted(aggregate["endpoints"])[:300]
    aggregate["secrets"] = aggregate["secrets"][:150]
    return aggregate


def enrich_live_hosts(live: list[dict], *, timeout: int = DEFAULT_TIMEOUT, max_js_per_host: int = 8,
                      max_pages_per_host: int = 3, threads: int = DEFAULT_THREADS) -> list[dict]:
    def one(item: dict) -> dict:
        urls = item.get("urls") or []
        if not urls:
            return item
        base = urls[0]
        page = _fetch(base["url"], timeout)
        if page is None or page.status_code >= 400:
            return item
        html = page.text[:1_000_000]
        item["well_known"] = _well_known(base["final_url"] or base["url"], timeout)
        links = extract_links(html, base["final_url"] or base["url"], same_host_only=True)
        js_urls = [u for u in links if _is_js(u)][:max_js_per_host]
        page_urls = [u for u in links if not _is_js(u)][:max_pages_per_host]
        js = analyze_js(js_urls, timeout=timeout)
        item["links"] = links[:200]
        item["js_files"] = js["files"]
        item["endpoints"] = js["endpoints"]
        item["secrets"] = js["secrets"]
        item["analyzed_pages"] = [base["url"]]
        for u in page_urls:
            r = _fetch(u, timeout)
            if r is not None and r.status_code < 400 and "text/html" in (r.headers.get("content-type") or ""):
                part = analyze_text(r.text[:500_000], source_url=u)
                item["endpoints"] = sorted(set(item["endpoints"]) | set(part["endpoints"]))[:300]
                item["secrets"].extend(part["secrets"])
                item["analyzed_pages"].append(u)
        item["secrets"] = item["secrets"][:150]
        return item

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        return list(ex.map(one, live))


def _host_priority(host: str, domain: str) -> tuple[int, int, str]:
    if host == domain:
        return (0, 0, host)
    if host == f"www.{domain}":
        return (1, 0, host)
    parts = set(re.split(r"[^a-z0-9]+", host.lower()))
    interesting = sum(1 for p in PRIORITY_PARTS if p in parts)
    return (2, -interesting, host)


def run_recon(domain: str, *, use_tools: bool = True, timeout: int = DEFAULT_TIMEOUT,
              threads: int = DEFAULT_THREADS, max_hosts: int = 250, enrich: bool = True) -> dict:
    enum = discover_subdomains(domain, use_tools=use_tools)
    hosts = sorted(enum["subdomains"], key=lambda h: _host_priority(h, domain))[:max_hosts]
    resolved = resolve_hosts(hosts, threads=threads)
    resolvable = sorted(resolved)
    live = probe_hosts(resolvable, timeout=timeout, threads=threads)
    live = [h for h in live if h.get("urls")]
    if enrich:
        live = enrich_live_hosts(live, timeout=timeout, threads=threads)
    dns = dns_records(domain)
    return {
        "domain": domain,
        "generated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "enum": enum,
        "dns": dns,
        "resolved_count": len(resolved),
        "live_hosts": live,
    }
