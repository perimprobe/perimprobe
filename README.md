# perimprobe

Authorized external attack-surface recon CLI for bug bounty hunters.

perimprobe is a small Python tool that turns a domain into a ranked recon report: subdomain discovery, DNS resolution, HTTP probing, JS/link extraction, endpoint and secret-like string detection, and optional LLM triage against a local OpenAI-compatible endpoint.

Only run this against targets you are authorized to test.

## Install

```bash
python3 -m pip install -e .
```

Optional external recon tools are used when present on `PATH` (`subfinder`, `assetfinder`, `gau`, `waybackurls`). The built-in fallbacks still work without them. Built-in passive sources include crt.sh, HackerTarget, AlienVault OTX, and Anubis, plus `dnspython` for DNS records with a `dig` fallback. Set `PERIMPROBE_SUBLIST3R=1` to also run the local `~/tools/Sublist3r/sublist3r.py` clone through the project venv (it needs `dnspython`, which perimprobe now installs).

## Usage

```bash
perimprobe example.com --output report.json --markdown report.md
perimprobe recon example.com --llm --markdown report.md
perimprobe report report.json --markdown report.md
```

Useful flags:

- `--no-tools`: skip optional external tools.
- `--no-enrich`: skip JS/link/secret enrichment.
- `--max-hosts N`: cap the number of discovered hosts probed.
- `--threads N`: parallel workers for DNS/HTTP work.
- `--timeout S`: per-request timeout.

## LLM triage

Set these env vars to point at an OpenAI-compatible endpoint:

```bash
export PERIMPROBE_LLM_BASE_URL=http://192.168.1.38:1234/v1
export PERIMPROBE_LLM_MODEL=huihui-ai_qwen3-coder-next-abliterated
perimprobe recon example.com --llm
```

## Output

The JSON report contains the discovered subdomains, DNS records, resolved/live hosts, extracted endpoints, secret-like findings, security-header gaps, robots/sitemap/security.txt data, and per-host scores. The Markdown report is a compact human-readable summary for triage.

## Status

v0.1.0 scaffold. Month-one goal: reliable recon chain plus LLM-assisted triage for authorized bug bounty targets.
