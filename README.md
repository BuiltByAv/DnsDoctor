# DnsDoctor

**Diagnose why a domain, website, or email isn't working — and get told how to fix it.**

DnsDoctor reads a domain's **AWS Route 53** configuration, verifies that what's published there
actually resolves and serves correctly on the public internet, probes the server(s) behind the
records for health, and produces a **prioritized diagnosis with remediation suggestions**.

> v1 is a one-shot **CLI diagnostic**. The check engine is built to be reusable by a future
> monitoring server (scheduled re-checks + alerting) without a rewrite.

## What it checks (v1)

- **Route 53 read** — locate the hosted zone for a domain and list its records.
- **DNS resolution** — does public DNS resolution match what Route 53 publishes? Catches bad NS
  delegation, propagation lag, and registrar-vs-Route53 mismatches.
- **Web/HTTP health** *(primary focus)* — HTTP/HTTPS reachability, redirect behavior, HTTP status,
  and TLS certificate validity + expiry.
- **Email presence** *(basic in v1)* — MX resolves, SPF/DMARC TXT records exist.

Each check produces a **Finding** (`ok` / `warn` / `fail`) with a plain-English remediation hint.
Findings are ordered so root causes surface above their symptoms.

## Install

Requires **Python 3.10+**.

```bash
python -m pip install -e .        # from the repo root
# or, with dev/test extras:
python -m pip install -e ".[dev]"
```

This installs a `dnsdoctor` console script.

## Usage

```bash
dnsdoctor check example.com                 # full diagnosis (interactive intake first)
dnsdoctor check example.com --no-interactive
dnsdoctor check example.com --json          # machine-readable output
dnsdoctor check example.com --profile myaws # use a named AWS profile
```

**AWS auth** uses the default boto3 credential chain (env vars, shared config/credentials,
IAM role). Only read-only Route 53 access is needed. If no credentials are available, DnsDoctor
degrades gracefully to public-DNS + web checks and tells you the Route 53 zone couldn't be read.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
```

## Roadmap (tracked TODOs)

- **Email deliverability (deep):** SPF syntax validation, DKIM selector lookups, DMARC policy parsing.
- **DNS correctness (deep):** registrar-vs-Route53 NS comparison (WHOIS/RDAP), dangling CNAME
  detection, TTL sanity, CAA records.
- **Monitoring server:** wrap the check engine in a small server (e.g. FastAPI + scheduler) that
  persists results and alerts on change/outage.
- **Multi-domain / config file** for watching several domains at once.
