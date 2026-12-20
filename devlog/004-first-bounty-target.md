# Devlog 004: First real bug bounty target

After wiring the toolchain and adding a scope guardrail, I pointed perimprobe at a real program: Shopify's public HackerOne program. I checked their policy first. It does not ban automated scanning outright, but it restricts hands-on testing to stores you create yourself, and the wildcard scope includes third-party developer apps. So this run stayed passive plus light probing: enumeration, DNS, one GET per live host. No nuclei, no dirsearch, no port scan.

Scope file was two lines: `shopify.com` and `shop.com`.

## What came back

26,479 subdomains from subfinder and friends. Only 90 resolved in DNS. 89 answered HTTP. Six endpoints, one secret-like string.

That ratio is the interesting part. Shopify's edge returns a 409 for hosts it does not recognize, so "resolved" and "interesting" diverge hard. Most of the 26k names are certificate-transparency noise: parked subdomains, wildcard DNS leftovers, per-merchant infrastructure that only resolves inside Shopify's own network views.

The one secret hit was a Cloudflare Access JWT embedded in a redirect URL on `collabs-staging.shopify.com`. It is a service token assertion, almost certainly expired, and it sits behind Cloudflare Access anyway. Not a finding. But it is exactly the kind of thing a human triager skips in seconds and a script surfaces for free.

URL mining pulled 2,280 historical URLs, almost all marketing parameters (`utm_*`, `gclid`, ad click IDs). Noise, but cheap noise.

## What it taught us

- Resolution rate is the bottleneck metric on huge scopes. If dnsx resolves 0.3% of enum output, the enum sources need work or the target just has a messy CT log.
- A 409-heavy edge means status-code filtering matters more than content analysis for triage.
- The report is already honest about thin results. That is a feature for a tool people will point at real programs.

The full JSON and Markdown reports are in `/tmp` on my machine, not published, since live-target recon output against a bounty program is not something to paste publicly.

## Status

Still 10/10 tests. Commits `f8cc4f5` (httpx pre-filter, `--scope`, secret aggregation) and `c5c22c4` (this devlog) are pushed.

Next: pick a program Theo is actually enrolled in, or keep Shopify for a deeper pass with his say-so on how aggressive to go.
