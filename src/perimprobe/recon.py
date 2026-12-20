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
        r"(?:[\"'`][^\"'`]{8,}[\"'`]|[^\s,;\"'`(){}\[\]:]{8,})"
    )),
]

ENDPOINT_RE = re.compile(
    r"[\"'`]((?:https?://[^\"'`\s]+)?/(?:api|v\d+|rest|graphql|gql|auth|oauth|sso|"
    r"admin|internal|user|users|account|accounts|billing|payment|payments|"
    r"upload|uploads|files|file|search|query|webhook|webhooks|ws|socket|sse|"
    r"login|logout|register|signup|password|reset|session|token|config|env|"
    r"health|status|metrics|debug|trace|actuator|swagger|openapi|docs)[^\"'`\s]*)[\"'`]",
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


INTERESTING_PATH_RE = re.compile(
    r"^/(?:api|v\d+|rest|graphql|gql|auth|oauth|sso|admin|internal|user|users|"
    r"account|accounts|billing|payment|payments|upload|uploads|files|file|"
    r"search|query|webhook|webhooks|ws|socket|sse|login|logout|register|"
    r"signup|password|reset|session|token|config|env|health|status|metrics|"
    r"debug|trace|actuator|swagger|openapi|docs|console|dashboard|portal|"
    r"manage|manager|export|import|backup|report|reports|xml|json|soap|rpc)[^\s?#]*",
    re.I,
)


def _interesting_path(url: str) -> str:
    try:
        parsed = urllib.parse.urlparse(url if "://" in url else f"https://{url}")
    except Exception:
        return ""
    path = parsed.path or "/"
    if INTERESTING_PATH_RE.match(path):
        return (parsed.path + (("?" + parsed.query) if parsed.query else ""))[:300]
    return ""


def _in_scope(host: str, scopes: Iterable[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == s or host.endswith("." + s) for s in scopes)


def mine_urls(urls: Iterable[str], *, max_urls: int = 5000) -> dict:
    params: dict[str, list[str]] = {}
    endpoints: set[str] = set()
    kept = 0
    for raw in urls:
        if kept >= max_urls:
            break
        url = raw.strip()
        if not url:
            continue
        kept += 1
        if "://" not in url:
            url = "https://" + url
        url = urllib.parse.urldefrag(url).url
        try:
            parsed = urllib.parse.urlparse(url)
        except Exception:
            continue
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            continue
        path = _interesting_path(url)
        if path:
            endpoints.add(path)
        try:
            pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        except Exception:
            pairs = []
        for key, _value in pairs:
            key = key.strip()[:100]
            if not key:
                continue
            bucket = params.setdefault(key, [])
            if len(bucket) < 3:
                bucket.append(url[:300])
    return {
        "params": {k: sorted(set(v)) for k, v in sorted(params.items())},
        "endpoints": sorted(endpoints)[:500],
        "urls_seen": kept,
    }


def discover_subdomains(domain: str, *, use_tools: bool = True, include_common: bool = True,
                        extra_hosts: Iterable[str] | None = None) -> dict:
    domain = domain.lower().strip().rstrip(".")
    subs = {domain}
    sources: dict[str, int] = {}
    historical: list[str] = []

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
            urls = _run(["gau", domain], timeout=180)
            found = _urls_to_hosts(urls, domain)
            subs.update(found)
            sources["gau"] = len(found)
            historical.extend(urls)
        if _which("waybackurls"):
            urls = _run(["waybackurls", domain], timeout=180)
            found = _urls_to_hosts(urls, domain)
            subs.update(found)
            sources["waybackurls"] = len(found)
            historical.extend(urls)

    if extra_hosts:
        extra = {h.lower().strip().lstrip("*.") for h in extra_hosts if h.strip()}
        extra = {h for h in extra if h == domain or h.endswith("." + domain)}
        before = len(subs)
        subs.update(extra)
        if extra:
            sources["hosts_file"] = len(subs) - before

    common = {f"{name}.{domain}" for name in COMMON_SUBDOMAINS}
    before = len(subs)
    subs.update(common)
    if include_common:
        sources["common_wordlist"] = len(subs) - before

    deduped = list(dict.fromkeys(historical))[:5000]
    return {
        "domain": domain,
        "subdomains": sorted(subs),
        "sources": sources,
        "historical_urls": deduped,
    }


ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _resolv_conf_nameservers() -> list[str]:
    servers = []
    try:
        for line in open("/etc/resolv.conf"):
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                servers.append(parts[1])
    except OSError:
        pass
    return servers[:3]


def _dnsx_resolve(hosts: list[str], *, timeout: int = 60) -> dict[str, list[str]] | None:
    if not _which("dnsx") or len(hosts) < 20:
        return None
    fd, list_path = tempfile.mkstemp(prefix="perimprobe-dnsx-", suffix=".txt")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(hosts))
        cmd = ["dnsx", "-l", list_path, "-a", "-resp", "-silent", "-retry", "1"]
        for server in _resolv_conf_nameservers():
            cmd += ["-r", server]
        lines = _run(cmd, timeout=timeout)
    finally:
        try:
            os.unlink(list_path)
        except OSError:
            pass
    resolved: dict[str, list[str]] = {}
    for line in lines:
        line = ANSI_RE.sub("", line).strip()
        m = re.match(r"^([A-Za-z0-9._-]+)\s+\[[A-Za-z]+\]\s+\[([^\]]+)\]", line)
        if not m:
            continue
        host = m.group(1).lower().rstrip(".")
        ips = sorted({ip.strip() for ip in m.group(2).split(",") if ip.strip()})
        if ips:
            resolved.setdefault(host, []).extend(ips)
    if not resolved:
        return None
    return {h: sorted(set(ips)) for h, ips in resolved.items()}


def resolve_hosts(hosts: Iterable[str], *, threads: int = DEFAULT_THREADS) -> dict[str, list[str]]:
    hosts = list(dict.fromkeys(hosts))

    fast = _dnsx_resolve(hosts)
    if fast is not None:
        return fast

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


HTTPX_PROBE_THRESHOLD = 150


def _httpx_probe(hosts: list[str], *, timeout: int = 10,
                 threads: int = DEFAULT_THREADS) -> set[str] | None:
    if not _which("httpx") or len(hosts) < HTTPX_PROBE_THRESHOLD:
        return None
    fd, list_path = tempfile.mkstemp(prefix="perimprobe-httpx-", suffix=".txt")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(hosts))
        lines = _run(
            ["httpx", "-l", list_path, "-silent", "-json", "-sc", "-title",
             "-td", "-server", "-fr", "-timeout", str(timeout),
             "-threads", str(min(threads * 4, 100)), "-rl", "400"],
            timeout=600,
        )
    finally:
        try:
            os.unlink(list_path)
        except OSError:
            pass
    live = set()
    for line in lines:
        try:
            d = json.loads(line)
        except Exception:
            continue
        if d.get("failed"):
            continue
        code = d.get("status_code")
        if not code:
            continue
        host = (d.get("host") or "").lower()
        if not host:
            try:
                host = (urllib.parse.urlparse(d.get("url", "")).hostname or "").lower()
            except Exception:
                host = ""
        if host:
            live.add(host)
    return live or None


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
    seen = set()
    deduped = []
    for s in aggregate["secrets"]:
        key = (s.get("type"), s.get("match"))
        if key not in seen:
            seen.add(key)
            deduped.append(s)
    aggregate["secrets"] = deduped[:150]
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


def _katana_urls(base_url: str, *, timeout: int = 60) -> list[str]:
    if not _which("katana"):
        return []
    return _run(
        ["katana", "-u", base_url, "-d", "2", "-silent", "-timeout", "10",
         "-c", "10", "-jc"],
        timeout=timeout,
    )[:500]


def _url_in_domain(url: str, domain: str) -> bool:
    try:
        host = urllib.parse.urlparse(url if "://" in url else f"https://{url}").hostname or ""
    except Exception:
        return False
    host = host.lower()
    return host == domain or host.endswith("." + domain)


def crawl_live_hosts(live: list[dict], domain: str, *, max_hosts: int = 5,
                     timeout: int = DEFAULT_TIMEOUT,
                     threads: int = DEFAULT_THREADS) -> list[dict]:
    targets = [h for h in live if h.get("urls")][:max_hosts]

    def one(item: dict) -> dict:
        base = item["urls"][0]
        origin = _origin(base.get("final_url") or base.get("url") or "")
        if not origin:
            return item
        raw = _katana_urls(origin)
        same = [u for u in raw if _url_in_domain(u, domain)]
        item["crawl_url_count"] = len(same)
        js_urls = [u for u in same if _is_js(u)]
        endpoints = sorted({_interesting_path(u) for u in same} - {""})
        params: dict[str, list[str]] = {}
        for u in same[:2000]:
            try:
                parsed = urllib.parse.urlparse(u)
            except Exception:
                continue
            for key, _value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
                key = key.strip()[:100]
                if key:
                    params.setdefault(key, u[:300])
        item["crawl_endpoints"] = endpoints[:200]
        if params:
            item["crawl_params"] = {k: sorted(set(v)) for k, v in sorted(params.items())}
        if js_urls:
            js = analyze_js(js_urls[:25], timeout=timeout)
            item["endpoints"] = sorted(set(item.get("endpoints", [])) | set(js["endpoints"]) | set(endpoints))[:300]
            item["secrets"] = (item.get("secrets", []) + js["secrets"])[:150]
            item["js_files"] = (item.get("js_files", []) + js["files"])[:50]
        else:
            item["endpoints"] = sorted(set(item.get("endpoints", [])) | set(endpoints))[:300]
        return item

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(threads, 4)) as ex:
        enriched = list(ex.map(one, targets))
    idx = {id(h): h for h in enriched}
    return [idx.get(id(h), h) for h in live]


def run_nuclei(urls: list[str], *, timeout: int = 600) -> dict:
    if not _which("nuclei"):
        return {"ok": False, "error": "nuclei not installed"}
    if not os.path.isdir(os.path.expanduser("~/nuclei-templates")):
        return {"ok": False, "error": "nuclei templates missing; run `nuclei -update-templates` first"}
    fd, list_path = tempfile.mkstemp(prefix="perimprobe-nuclei-", suffix=".txt")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(urls[:100]))
        lines = _run(
            ["nuclei", "-l", list_path, "-severity", "critical,high,medium",
             "-jsonl", "-silent", "-c", "25", "-timeout", "10", "-duc"],
            timeout=timeout,
        )
    finally:
        try:
            os.unlink(list_path)
        except OSError:
            pass
    findings = []
    for line in lines:
        try:
            d = json.loads(line)
        except Exception:
            continue
        info = d.get("info") or {}
        findings.append({
            "template": d.get("template-id", ""),
            "name": info.get("name", ""),
            "severity": info.get("severity", ""),
            "type": d.get("type", ""),
            "matched_at": d.get("matched-at", ""),
            "host": d.get("host", ""),
        })
    return {"ok": True, "count": len(findings), "findings": findings[:300]}


def run_port_scan(resolved: dict[str, list[str]], *, top_ports: int = 100,
                  timeout: int = 300) -> dict[str, list[int]]:
    if not _which("naabu"):
        return {}
    ips = sorted({ip for host_ips in resolved.values() for ip in host_ips})[:50]
    if not ips:
        return {}
    lines = _run(
        ["naabu", "-host", ",".join(ips), "-top-ports", str(top_ports), "-silent"],
        timeout=timeout,
    )
    open_ports: dict[str, list[int]] = {}
    for line in lines:
        m = re.match(r"^([0-9a-fA-F.:]+):(\d+)$", line.strip())
        if m:
            open_ports.setdefault(m.group(1), []).append(int(m.group(2)))
    return {ip: sorted(set(ports)) for ip, ports in open_ports.items()}


def run_dirsearch(url: str, *, timeout: int = 150) -> list[dict]:
    root = os.path.expanduser("~/tools/dirsearch")
    script = os.path.join(root, "dirsearch.py")
    venv_python = os.path.join(root, ".venv", "bin", "python")
    if not os.path.exists(script):
        return []
    py = venv_python if os.path.exists(venv_python) else sys.executable
    fd, out_path = tempfile.mkstemp(prefix="perimprobe-dirsearch-", suffix=".json")
    os.close(fd)
    try:
        subprocess.run(
            [py, script, "-u", url, "-q", "-O", "json",
             "-o", out_path, "-e", "php,asp,aspx,jsp,json,xml,html,js",
             "--timeout=8", "-t", "10"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout,
        )
        try:
            data = json.loads(open(out_path, encoding="utf-8", errors="ignore").read())
        except Exception:
            return []
        results = data.get("results", []) if isinstance(data, dict) else []
        out = []
        for r in results[:200]:
            if isinstance(r, dict) and r.get("url"):
                out.append({"url": r.get("url"), "status": r.get("status"),
                            "content_length": r.get("content_length")})
        return out
    except Exception:
        return []
    finally:
        try:
            os.unlink(out_path)
        except OSError:
            pass


def _host_priority(host: str, domain: str) -> tuple[int, int, str]:
    if host == domain:
        return (0, 0, host)
    if host == f"www.{domain}":
        return (1, 0, host)
    parts = set(re.split(r"[^a-z0-9]+", host.lower()))
    interesting = sum(1 for p in PRIORITY_PARTS if p in parts)
    return (2, -interesting, host)


def run_recon(domain: str, *, use_tools: bool = True, timeout: int = DEFAULT_TIMEOUT,
              threads: int = DEFAULT_THREADS, max_hosts: int = 250, enrich: bool = True,
              extra_hosts: Iterable[str] | None = None, crawl: bool = True,
              crawl_hosts: int = 5, nuclei: bool = False, port_scan: bool = False,
              dirsearch: bool = False, scope: Iterable[str] | None = None) -> dict:
    enum = discover_subdomains(domain, use_tools=use_tools, extra_hosts=extra_hosts)
    if scope:
        scopes = sorted({s.lower().strip().rstrip(".") for s in scope if s.strip()})
        explicit = {h.lower().strip().lstrip("*.") for h in (extra_hosts or []) if h.strip()}
        before = len(enum["subdomains"])
        enum["subdomains"] = [
            h for h in enum["subdomains"] if _in_scope(h, scopes) or h in explicit
        ]
        enum["sources"]["scope_filter"] = before - len(enum["subdomains"])
    mining = mine_urls(enum.get("historical_urls", []))
    hosts = sorted(enum["subdomains"], key=lambda h: _host_priority(h, domain))[:max_hosts]
    resolved = resolve_hosts(hosts, threads=threads)
    resolvable = sorted(resolved)
    probe_set = resolvable
    if len(resolvable) > HTTPX_PROBE_THRESHOLD:
        fast_live = _httpx_probe(resolvable, timeout=min(timeout, 10), threads=threads)
        if fast_live is not None:
            probe_set = [h for h in resolvable if h in fast_live]
            if not probe_set:
                probe_set = resolvable[:max_hosts]
    live = probe_hosts(probe_set, timeout=timeout, threads=threads)
    live = [h for h in live if h.get("urls")]
    for h in live:
        h["ips"] = resolved.get(h.get("host", ""), [])
    if enrich:
        live = enrich_live_hosts(live, timeout=timeout, threads=threads)
    if crawl:
        live = crawl_live_hosts(live, domain, max_hosts=crawl_hosts, timeout=timeout, threads=threads)

    findings: dict = {
        "mining": {
            "urls_seen": mining["urls_seen"],
            "params": mining["params"],
            "historical_endpoints": mining["endpoints"],
        },
    }

    if port_scan:
        open_ports = run_port_scan(resolved)
        if open_ports:
            for h in live:
                ports = sorted({p for ip in h.get("ips", []) for p in open_ports.get(ip, [])})
                if ports:
                    h["open_ports"] = ports
            findings["port_scan"] = {"hosts_scanned": min(50, len({ip for v in resolved.values() for ip in v})),
                                     "open": sum(len(v) for v in open_ports.values())}

    if nuclei:
        urls = [u["url"] for h in live[:25] for u in (h.get("urls") or [])[:1]]
        findings["nuclei"] = run_nuclei(urls)

    if dirsearch:
        hits = []
        for h in live[:2]:
            base = (h.get("urls") or [{}])[0].get("url")
            if not base:
                continue
            for r in run_dirsearch(base):
                hits.append({"host": h.get("host"), **r})
        if hits:
            findings["dirsearch"] = {"count": len(hits), "hits": hits[:200]}

    dns = dns_records(domain)
    return {
        "domain": domain,
        "generated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "enum": enum,
        "dns": dns,
        "resolved_count": len(resolved),
        "live_hosts": live,
        "findings": findings,
    }
