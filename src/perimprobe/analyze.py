from __future__ import annotations

import re
from typing import Iterable

INTERESTING_HOST_PARTS = (
    "api", "admin", "dev", "staging", "stage", "test", "qa", "internal", "intranet",
    "vpn", "gateway", "auth", "login", "sso", "oauth", "account", "accounts",
    "portal", "dashboard", "console", "manage", "manager", "graphql", "gql", "rest",
    "ws", "websocket", "debug", "metrics", "monitor", "status", "health", "backup",
    "old", "legacy", "beta", "alpha", "sandbox", "demo", "corp", "office",
)

TITLE_HINTS = (
    "login", "log in", "sign in", "admin", "dashboard", "portal", "console",
    "api", "docs", "swagger", "graphql", "status", "health", "metrics", "debug",
    "panel", "manage", "account", "billing", "payment",
)

TECH_HINTS = (
    "wordpress", "wp-json", "joomla", "drupal", "laravel", "rails", "django",
    "spring", "asp.net", "sharepoint", "confluence", "jira", "gitlab", "jenkins",
    "grafana", "kibana", "prometheus", "nginx", "apache", "cloudflare", "azure",
    "aws", "google", "firebase", "supabase", "vercel", "netlify", "heroku",
)


def _host_score(host: str) -> int:
    parts = set(re.split(r"[^a-z0-9]+", host.lower()))
    return sum(1 for p in INTERESTING_HOST_PARTS if p in parts)


def score_host(item: dict) -> dict:
    host = item.get("host", "")
    urls = item.get("urls") or []
    if not urls:
        return {**item, "score": 0, "reasons": ["no live http(s) response"]}
    primary = urls[0]
    status = int(primary.get("status") or 0)
    title = (primary.get("title") or "").lower()
    server = (primary.get("server") or "").lower()
    generator = (primary.get("generator") or "").lower()
    endpoints = item.get("endpoints") or []
    secrets = item.get("secrets") or []
    js_files = item.get("js_files") or []

    score = 0
    reasons = []

    if status == 200:
        score += 10
        reasons.append("HTTP 200")
    elif status in (301, 302, 303, 307, 308):
        score += 3
        reasons.append(f"redirect {status}")
    elif status == 401:
        score += 7
        reasons.append("auth required")
    elif status == 403:
        score += 6
        reasons.append("forbidden but reachable")
    elif status == 404:
        score += 1
        reasons.append("404 root")
    else:
        score += 2
        reasons.append(f"HTTP {status}")

    if any(h in title for h in TITLE_HINTS):
        score += 8
        reasons.append(f"interesting title: {primary.get('title', '')[:80]}")

    hay = " ".join([server, generator, primary.get("content_type", "")]).lower()
    tech = [t for t in TECH_HINTS if t in hay]
    if tech:
        score += min(8, len(tech) * 2)
        reasons.append("tech: " + ", ".join(tech[:5]))

    missing_security = primary.get("security_missing") or []
    if missing_security:
        score += min(3, len(missing_security))
        reasons.append("missing security headers: " + ", ".join(missing_security[:4]))

    score += min(12, _host_score(host) * 3)
    if _host_score(host):
        reasons.append("interesting hostname")

    score += min(15, len(endpoints) // 3)
    if endpoints:
        reasons.append(f"{len(endpoints)} endpoints")

    score += min(30, len(secrets) * 15)
    if secrets:
        types = sorted({s.get("type", "?") for s in secrets})
        reasons.append("secret-like strings: " + ", ".join(types[:5]))

    score += min(6, len(js_files) // 2)
    if js_files:
        reasons.append(f"{len(js_files)} JS files analyzed")

    item["score"] = score
    item["reasons"] = reasons[:12]
    return item


def rank_hosts(live: Iterable[dict]) -> list[dict]:
    scored = [score_host(dict(item)) for item in live]
    return sorted(scored, key=lambda x: (x.get("score", 0), x.get("host", "")), reverse=True)
