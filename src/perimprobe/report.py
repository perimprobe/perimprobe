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
        "findings": recon.get("findings", {}),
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
    secret_groups: dict[tuple, dict] = {}
    for host in report.get("hosts", []):
        for s in host.get("secrets", []):
            key = (s.get("type", "?"), s.get("match", ""))
            entry = secret_groups.setdefault(key, {"type": key[0], "match": key[1], "hosts": set(), "sources": []})
            entry["hosts"].add(host.get("host", ""))
            if len(entry["sources"]) < 3:
                entry["sources"].append(s.get("source", ""))
    secrets = sorted(secret_groups.values(), key=lambda x: -len(x["hosts"]))
    if secrets:
        lines += ["", "## Secret-like findings", "", "| Type | Match | Hosts | Example source |", "|---|---|---:|---|"]
        for s in secrets[:100]:
            lines.append(
                "| {type} | {match} | {count} | {source} |".format(
                    type=_md_escape(s.get("type", "")),
                    match=_md_escape(s.get("match", "")),
                    count=len(s.get("hosts", set())),
                    source=_md_escape((s.get("sources") or [""])[0]),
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
    findings = report.get("findings") or {}
    mining = findings.get("mining") or {}
    params = mining.get("params") or {}
    hist_eps = mining.get("historical_endpoints") or []
    nuclei = findings.get("nuclei") or {}
    dirsearch = findings.get("dirsearch") or {}
    port_scan = findings.get("port_scan") or {}

    lines += ["", "## URL mining", ""]
    lines.append(f"- Historical URLs analyzed: {mining.get('urls_seen', 0)}")
    lines.append(f"- Unique query parameters: {len(params)}")
    lines.append(f"- Historical interesting endpoints: {len(hist_eps)}")
    if params:
        lines += ["", "| Parameter | Example URLs |", "|---|---|"]
        for name, examples in list(params.items())[:60]:
            lines.append(f"| {_md_escape(name)} | {_md_escape('; '.join(examples[:2]))} |")
    if hist_eps:
        lines += ["", "### Historical endpoints (top 100)", ""]
        for ep in hist_eps[:100]:
            lines.append(f"- `{_md_escape(ep)}`")

    open_port_hosts = [h for h in report.get("hosts", []) if h.get("open_ports")]
    if open_port_hosts:
        lines += ["", "## Open ports (naabu top-100)", "", "| Host | IPs | Ports |", "|---|---|---|"]
        for h in open_port_hosts[:50]:
            lines.append(
                "| {host} | {ips} | {ports} |".format(
                    host=_md_escape(h.get("host", "")),
                    ips=_md_escape(", ".join(h.get("ips", []))),
                    ports=_md_escape(", ".join(str(p) for p in h.get("open_ports", []))),
                )
            )
    elif port_scan:
        lines += ["", "## Port scan", "", f"Scanned {port_scan.get('hosts_scanned', 0)} IPs, {port_scan.get('open', 0)} open ports found."]

    nuclei_findings = nuclei.get("findings") or []
    if nuclei_findings:
        lines += ["", "## Nuclei findings", "", "| Severity | Template | Name | Matched at |", "|---|---|---|---|"]
        for f in nuclei_findings[:100]:
            lines.append(
                "| {sev} | {tpl} | {name} | {at} |".format(
                    sev=_md_escape(f.get("severity", "")),
                    tpl=_md_escape(f.get("template", "")),
                    name=_md_escape(f.get("name", "")),
                    at=_md_escape(f.get("matched_at", "")),
                )
            )
    elif nuclei:
        lines += ["", "## Nuclei", "", f"Nuclei scan did not complete: {nuclei.get('error', 'no findings')}"]

    dir_hits = dirsearch.get("hits") or []
    if dir_hits:
        lines += ["", "## Dirsearch hits", "", "| Host | URL | Status | Size |", "|---|---|---:|---:|"]
        for h in dir_hits[:100]:
            lines.append(
                "| {host} | {url} | {status} | {size} |".format(
                    host=_md_escape(h.get("host", "")),
                    url=_md_escape(h.get("url", "")),
                    status=h.get("status", ""),
                    size=h.get("content_length", ""),
                )
            )

    triage = report.get("llm_triage")
    if triage:
        lines += ["", "## LLM triage", ""]
        if triage.get("ok"):
            lines.append(str(triage.get("triage") or "").strip() or "(no triage output)")
        else:
            lines.append(f"LLM triage failed: {triage.get('error')}")
    return "\n".join(lines) + "\n"
