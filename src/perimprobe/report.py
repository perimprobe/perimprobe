from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _md_escape(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def build_report(domain: str, recon: dict) -> dict:
    return {
        "tool": "perimprobe",
        "version": "0.1.0",
        "domain": domain,
        "generated_at": recon.get("generated_at") or datetime.now(timezone.utc).isoformat(),
        "summary": {
            "subdomains": len(recon.get("enum", {}).get("subdomains", [])),
            "resolved": recon.get("resolved_count", 0),
            "live_hosts": len(recon.get("live_hosts", [])),
            "endpoints": sum(len(h.get("endpoints", [])) for h in recon.get("live_hosts", [])),
            "secrets": sum(len(h.get("secrets", [])) for h in recon.get("live_hosts", [])),
            "dns_records": sum(len(v) for v in recon.get("dns", {}).values()),
        },
        "enum": recon.get("enum", {}),
        "dns": recon.get("dns", {}),
        "hosts": recon.get("live_hosts", []),
    }


def write_json(report: dict, path: str | Path) -> None:
    Path(path).write_text(json.dumps(report, indent=2) + "\n")


def to_markdown(report: dict) -> str:
    summary = report.get("summary", {})
    lines = [
        f"# perimprobe report: {report.get('domain')}",
        "",
        f"Generated: {report.get('generated_at')}",
        "",
        "## Summary",
        "",
        f"- Subdomains discovered: {summary.get('subdomains', 0)}",
        f"- Resolved hosts: {summary.get('resolved', 0)}",
        f"- Live HTTP(S) hosts: {summary.get('live_hosts', 0)}",
        f"- Endpoints extracted: {summary.get('endpoints', 0)}",
        f"- Secret-like strings: {summary.get('secrets', 0)}",
        f"- DNS records: {summary.get('dns_records', 0)}",
        "",
        "## Top hosts",
        "",
        "| Score | Host | Status | Title | Reasons |",
        "|---:|---|---:|---|---|",
    ]
    for host in report.get("hosts", [])[:25]:
        primary = (host.get("urls") or [{}])[0]
        lines.append(
            "| {score} | {host} | {status} | {title} | {reasons} |".format(
                score=host.get("score", 0),
                host=_md_escape(host.get("host", "")),
                status=primary.get("status", ""),
                title=_md_escape(primary.get("title", "")),
                reasons=_md_escape("; ".join(host.get("reasons", []))),
            )
        )
    dns = report.get("dns") or {}
    if dns:
        lines += ["", "## DNS records", "", "| Type | Values |", "|---|---|"]
        for rtype, values in dns.items():
            shown = "; ".join(str(v) for v in values[:8])
            if len(values) > 8:
                shown += f"; +{len(values) - 8} more"
            lines.append(f"| {_md_escape(rtype)} | {_md_escape(shown)} |")
    secrets = []
    for host in report.get("hosts", []):
        for s in host.get("secrets", []):
            secrets.append({"host": host.get("host"), **s})
    if secrets:
        lines += ["", "## Secret-like findings", "", "| Host | Type | Match | Source |", "|---|---|---|---|"]
        for s in secrets[:100]:
            lines.append(
                "| {host} | {type} | {match} | {source} |".format(
                    host=_md_escape(s.get("host", "")),
                    type=_md_escape(s.get("type", "")),
                    match=_md_escape(s.get("match", "")),
                    source=_md_escape(s.get("source", "")),
                )
            )
    endpoints = []
    for host in report.get("hosts", []):
        for ep in host.get("endpoints", [])[:50]:
            endpoints.append({"host": host.get("host"), "endpoint": ep})
    if endpoints:
        lines += ["", "## Endpoints", "", "| Host | Endpoint |", "|---|---|"]
        for e in endpoints[:200]:
            lines.append(f"| {_md_escape(e.get('host',''))} | {_md_escape(e.get('endpoint',''))} |")
    triage = report.get("llm_triage")
    if triage:
        lines += ["", "## LLM triage", ""]
        if triage.get("ok"):
            lines.append(str(triage.get("triage") or "").strip() or "(no triage output)")
        else:
            lines.append(f"LLM triage failed: {triage.get('error')}")
    return "\n".join(lines) + "\n"
