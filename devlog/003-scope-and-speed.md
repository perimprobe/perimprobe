# Devlog 003: Scope guardrails and fast probing

Last round wired the Go recon stack into the pipeline. This round was about making it safe and fast enough to point at a real target.

## httpx as a pre-filter

The Python prober tries every resolved host over HTTP and HTTPS, which is fine for a few dozen hosts but painful when subfinder returns thousands. httpx is built for exactly this: fast concurrent probing that only reports hosts that answer.

Now, when the resolved list passes 150 hosts, perimprobe runs httpx first and only sends the live ones to the deeper Python prober, which still captures the security headers and page details httpx skips. Hosts that fail the fast probe are dropped, matching what the slow prober would have found anyway.

Verified against the Juice Shop wildcard setup: 160 synthetic hosts, httpx found 159 live in a few seconds.

## --scope for authorization

A recon tool that probes hosts needs a way to stay inside what you're allowed to test. `--scope FILE` takes a plain list of domain suffixes, one per line:

```
example.com
api.partner.org
```

Every discovered subdomain is filtered against those suffixes before probing. `api.example.com` matches scope `example.com`; `evil-example.com` does not. The report records how many hosts the filter removed.

## Secret aggregation

The first Juice Shop run produced 246 secret findings, but most were the same key repeated across mirrored vhosts. The Markdown report now groups secrets by type and match value, shows how many distinct hosts each appears on, and keeps one example source. That turns a wall of duplicates into a short list of "this JWT is everywhere" signals.

## Status

10/10 tests pass. Committed as `f8cc4f5`.

Next: a run against a real in-scope bug bounty target, then devlog 004 with whatever falls out.
