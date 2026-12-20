from __future__ import annotations

import json
import os
from typing import Any

import requests


def _endpoint() -> str:
    return os.environ.get("PERIMPROBE_LLM_BASE_URL", "http://192.168.1.38:1234/v1").rstrip("/")


def _model() -> str:
    return os.environ.get("PERIMPROBE_LLM_MODEL", "huihui-ai_qwen3-coder-next-abliterated")


def triage_report(report: dict, *, timeout: int = 300) -> dict[str, Any]:
    summary = report.get("summary", {})
    top = report.get("hosts", [])[:15]
    compact_hosts = []
    for h in top:
        primary = (h.get("urls") or [{}])[0]
        compact_hosts.append({
            "host": h.get("host"),
            "score": h.get("score"),
            "status": primary.get("status"),
            "title": primary.get("title"),
            "reasons": h.get("reasons", []),
            "endpoints": (h.get("endpoints") or [])[:20],
            "secrets": h.get("secrets", [])[:10],
            "security_missing": primary.get("security_missing", []),
            "robots_disallow": len(((h.get("well_known") or {}).get("robots") or {}).get("disallow", [])),
            "sitemap_urls": len((h.get("well_known") or {}).get("sitemap_urls", [])),
        })
    prompt = {
        "task": "Triage this authorized bug-bounty recon report. Rank the most promising hosts and endpoints, name likely bug classes to test first, and call out risky secret-like findings without inventing impact.",
        "rules": [
            "Only use evidence in the report.",
            "Say when evidence is thin.",
            "Prefer concrete next checks over generic advice.",
            "Do not claim a vulnerability is confirmed unless the report proves it.",
        ],
        "summary": summary,
        "top_hosts": compact_hosts,
    }
    try:
        r = requests.post(
            f"{_endpoint()}/chat/completions",
            json={
                "model": _model(),
                "messages": [
                    {"role": "system", "content": "You are a senior bug bounty triage assistant. Return concise Markdown."},
                    {"role": "user", "content": json.dumps(prompt, indent=2)},
                ],
                "temperature": 0.2,
                "stream": False,
            },
            timeout=timeout,
        )
        r.raise_for_status()
        data = r.json()
        text = data.get("choices", [{}])[0].get("message", {}).get("content", "")
        return {"ok": True, "model": _model(), "endpoint": _endpoint(), "triage": text}
    except Exception as e:
        return {"ok": False, "model": _model(), "endpoint": _endpoint(), "error": str(e)}
