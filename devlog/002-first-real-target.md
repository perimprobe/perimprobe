# Devlog 002: first real target, Juice Shop in Docker

Week two. The recon chain is now wired end to end and I finally ran it against something that fights back: OWASP Juice Shop in a local Docker container.

## What got built

- `dnsx` does bulk resolution now (with a fallback to threaded socket lookups). It needed the systemd-resolved stub passed explicitly via `-r`, learned that the hard way.
- `katana` crawls the top live hosts with JS-aware parsing (`-jc`). Found endpoints and extra scripts the static fetcher missed.
- `gau`/`waybackurls` URLs are no longer thrown away after host extraction. They feed a mining pass that pulls out query parameters and historically interesting endpoints.
- `--hosts FILE` lets you feed an explicit subdomain list, which is how I tested multi-host behavior without real DNS.
- Opt-in flags for the heavy hitters: `--nuclei` (needs `nuclei -update-templates`), `--port-scan` (naabu top-100), `--dirsearch`.
- Endpoint extraction now handles backtick-quoted strings, which is how modern JS bundles write API paths. That alone took endpoints from 0 to thousands on Juice Shop.
- LLM triage timeout went to 300s because the 27B local model thinks before it speaks.

## The test setup

Juice Shop container published on host port 80, plus wildcard DNS via `*.127.0.0.1.nip.io` so `admin.`, `api.`, `staging.` and friends all resolve to localhost. A hosts file fed the subdomain list in.

## What it found

- 510 subdomains discovered (subfinder did the heavy lifting again), 60 resolved, 57 live hosts. Every vhost answers because docker-proxy doesn't care about Host headers, which is its own lesson about wildcard targets.
- 2,728 endpoints extracted, mostly `/api/*` and `/rest/*` routes pulled out of the JS chunks.
- Port scan surfaced the real open ports on the test box, including Postgres on 5432. Scanning localhost is a good reminder to keep `--port-scan` opt-in.
- dirsearch returned 112 hits including `/api-docs`.
- nuclei tagged a metrics exposure and a CVE match.
- LLM triage (local qwen3-coder 27B over LAN) produced a sane ranked summary: admin/account hosts first, secret extraction and auth flows as the top bug classes.

## Honest caveats

All 57 vhosts serve the identical app, so per-host scores are flat and the "top hosts" are basically noise. Secret matches are pattern hits, not verified leaks. And katana still misses XHR endpoints that never appear as literals in JS.

Repo: https://github.com/perimprobe/perimprobe
Devlog index: https://perimprobe.github.io/perimprobe/
