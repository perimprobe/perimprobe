from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .analyze import rank_hosts
from .llm import triage_report
from .recon import DEFAULT_THREADS, DEFAULT_TIMEOUT, run_recon
from .report import build_report, to_markdown, write_json


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--output", "-o", help="Write JSON report to this path")
    p.add_argument("--markdown", "-m", help="Write Markdown report to this path")
    p.add_argument("--llm", action="store_true", help="Add optional LLM triage notes")
    p.add_argument("--llm-timeout", type=int, default=300, help="LLM triage timeout in seconds")


def _emit(report: dict, args: argparse.Namespace) -> int:
    if args.output:
        write_json(report, args.output)
    if args.markdown:
        Path(args.markdown).write_text(to_markdown(report))
    if args.llm:
        triage = triage_report(report, timeout=args.llm_timeout)
        report["llm_triage"] = triage
        if args.output:
            write_json(report, args.output)
        if args.markdown:
            Path(args.markdown).write_text(to_markdown(report))
        if triage.get("ok"):
            print(triage.get("triage", ""))
        else:
            print(f"LLM triage failed: {triage.get('error')}", file=sys.stderr)
    summary = report.get("summary", {})
    print(
        "perimprobe {version}: {domain} — {subs} subdomains, {resolved} resolved, "
        "{live} live hosts, {endpoints} endpoints, {secrets} secret-like strings".format(
            version=report.get("version", __version__),
            domain=report.get("domain", "?"),
            subs=summary.get("subdomains", 0),
            resolved=summary.get("resolved", 0),
            live=summary.get("live_hosts", 0),
            endpoints=summary.get("endpoints", 0),
            secrets=summary.get("secrets", 0),
        )
    )
    if args.output:
        print(f"JSON report: {args.output}")
    if args.markdown:
        print(f"Markdown report: {args.markdown}")
    return 0


def _read_hosts_file(path: str) -> list[str]:
    out = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


def cmd_recon(args: argparse.Namespace) -> int:
    extra_hosts = []
    if args.hosts:
        extra_hosts = _read_hosts_file(args.hosts)
    scope = []
    if args.scope:
        scope = _read_hosts_file(args.scope)
    recon = run_recon(
        args.domain,
        use_tools=not args.no_tools,
        timeout=args.timeout,
        threads=args.threads,
        max_hosts=args.max_hosts,
        enrich=not args.no_enrich,
        extra_hosts=extra_hosts,
        crawl=not args.no_crawl,
        crawl_hosts=args.crawl_hosts,
        nuclei=args.nuclei,
        port_scan=args.port_scan,
        dirsearch=args.dirsearch,
        scope=scope,
    )
    recon["live_hosts"] = rank_hosts(recon.get("live_hosts", []))
    report = build_report(args.domain, recon)
    return _emit(report, args)


def cmd_report(args: argparse.Namespace) -> int:
    data = json.loads(Path(args.input).read_text())
    if "summary" in data and "hosts" in data:
        report = data
    else:
        domain = data.get("domain") or args.domain
        if not domain:
            print("error: input has no domain; pass --domain", file=sys.stderr)
            return 2
        hosts = data.get("live_hosts", data.get("hosts", []))
        recon = {
            "domain": domain,
            "generated_at": data.get("generated_at"),
            "enum": data.get("enum", {}),
            "resolved_count": data.get("resolved_count", len(data.get("resolved", {}))),
            "live_hosts": rank_hosts(hosts),
        }
        report = build_report(domain, recon)
    return _emit(report, args)


def cmd_version(args: argparse.Namespace) -> int:
    print(f"perimprobe {__version__}")
    return 0


def _normalize_argv(argv: list[str]) -> list[str]:
    commands = {"recon", "report", "version", "-h", "--help"}
    if argv and argv[0] not in commands and not argv[0].startswith("-"):
        return ["recon", *argv]
    return argv


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="perimprobe", description="Authorized external attack-surface recon CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("recon", help="Run subdomain discovery, host probing, JS/secret analysis, and ranking")
    p.add_argument("domain")
    p.add_argument("--no-tools", action="store_true", help="Skip optional external tools (subfinder, gau, etc.)")
    p.add_argument("--no-enrich", action="store_true", help="Skip JS/link/secret enrichment")
    p.add_argument("--no-crawl", action="store_true", help="Skip katana crawling of live hosts")
    p.add_argument("--crawl-hosts", type=int, default=5, help="Max live hosts to crawl with katana")
    p.add_argument("--hosts", help="File with extra subdomains/hosts to include (one per line)")
    p.add_argument("--scope", help="File with in-scope domain suffixes (one per line); filters discovered hosts")
    p.add_argument("--nuclei", action="store_true", help="Run nuclei (medium+ severity) against live hosts; needs nuclei-templates")
    p.add_argument("--port-scan", action="store_true", help="Run naabu top-100 port scan on resolved IPs")
    p.add_argument("--dirsearch", action="store_true", help="Run dirsearch against the top 2 live hosts")
    p.add_argument("--max-hosts", type=int, default=250)
    p.add_argument("--threads", type=int, default=DEFAULT_THREADS)
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    _add_common(p)
    p.set_defaults(func=cmd_recon)

    p = sub.add_parser("report", help="Build Markdown/JSON report from a saved recon JSON")
    p.add_argument("input")
    p.add_argument("--domain", help="Override domain if missing from input")
    _add_common(p)
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("version", help="Print version")
    p.set_defaults(func=cmd_version)
    return parser


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    parser = build_parser()
    args = parser.parse_args(_normalize_argv(list(argv)))
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
