# Devlog 001: why perimprobe exists

Week one of building in public. The project is `perimprobe`, a recon CLI for authorized external attack-surface work, aimed at bug bounty hunters first.

## The pitch in one paragraph

Give it a domain, get back a ranked report: subdomains from passive sources, DNS records, live hosts with titles and server fingerprints, security-header gaps, JS endpoint and secret extraction, and an optional LLM triage pass that ranks what a junior hunter would look at first. JSON and Markdown reports out.

## Honest positioning

The recon space is crowded. subfinder, httpx, katana, and nuclei already cover most of the chain, and there are funded "AI hacker" products chasing the same story. The wedge I am aiming for is narrow: one stage done visibly better, fully open source, and output shaped for agents instead of raw tool dumps. If money ever comes from this, it is hosted scans or team workflow, not selling the CLI.

## What v0.1 actually does

- Passive subdomain enum: crt.sh, HackerTarget, AlienVault OTX, Anubis, plus subfinder, gau, and waybackurls when installed
- Opt-in Sublist3r through the project venv
- DNS records via dnspython (A, AAAA, MX, TXT, NS, CNAME, SOA) with a dig fallback
- Host probing with status, title, server header, and security-header gap scoring
- robots.txt, sitemap, and security.txt discovery
- JS and page analysis for API endpoints and secret-like strings (AWS, Google, JWT, Slack, GitHub, Stripe, SendGrid, Twilio, OpenAI-style keys, private keys, generic assignments)
- Host ranking that puts admin, api, dev, staging, auth, and friends ahead of the noise
- Optional LLM triage against a local OpenAI-compatible endpoint

Install is `pip install git+https://github.com/perimprobe/perimprobe` until PyPI happens (skipped for now, PyPI's acceptable-use terms are awkward for security tooling).

## What is next

Wire the rest of the ProjectDiscovery stack properly, run it against a real in-scope target from a public bug bounty program, and write down what breaks. That is the whole plan for week two.

Repo: https://github.com/perimprobe/perimprobe
