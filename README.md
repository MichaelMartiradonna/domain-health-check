# Domain Health Check (`domain-health-check`)

A zero-dependency, read-only Python CLI that checks **public records only** for any domain — email deliverability & authentication (`MX`, `SPF`, `DMARC`, optional `DKIM` selector), `TLS` certificate expiry, `HTTP -> HTTPS` redirect, and core `HTTP` security headers (`HSTS`, `CSP`, `X-Content-Type-Options`) — and outputs both **normalized JSON** and a **1-page plain-English HTML Executive Scorecard** (`--report-html`).

Designed for IT support troubleshooting, onboarding pre-checks, and non-intrusive small-business domain health reviews.

> **Read-Only Public Scope:** This tool queries only publicly published DNS records (via standard DNS-over-HTTPS) and makes ordinary visitor connections on ports 80 and 443 to read the public TLS certificate and HTTP/HTTPS response headers. Redirects are followed only to HTTPS pages on the same domain or its subdomains. It performs **no** port scanning, brute-forcing, credentialed access, or active vulnerability probing.

## How It Works

```mermaid
flowchart LR
    A["CLI Input<br/>example.com (+ optional --dkim-selector)"] --> B["Validate Bare Domain<br/>(Fail Closed on URLs/IPs)"]
    B --> C["Public DNS (DoH)<br/>MX · SPF · DMARC · Optional DKIM"]
    B --> D["Public TLS (443)<br/>Cert Validity & Days to Expiry"]
    B --> E["Public HTTP/HTTPS<br/>80→443 Redirect & Security Headers"]
    C --> F["Normalize & Score<br/>(0–100, Grade A–F)"]
    D --> F
    E --> F
    F --> G["Normalized JSON<br/>(stdout or --out)"]
    F --> H["1-Page HTML Scorecard<br/>(--report-html, print-to-PDF)"]
```

## Checks Included

| Check ID | Category | What It Inspects |
|---|---|---|
| `dns_mx` | Email Deliverability | Public `MX` records (flags missing MX or Null MX `0 .`) |
| `email_spf` | Email Authentication | Single `v=spf1` TXT record, `-all`/`~all` vs `+all`/`?all`, `redirect=` delegation (noted, not followed), RFC 7208 10-lookup limit (direct mechanisms only; nested includes are not expanded) |
| `email_dmarc` | Email Authentication | `_dmarc.<domain>` policy (`p=reject`/`quarantine`/`none`), partial `pct=` rollout, and `rua=` reporting |
| `email_dkim` | Email Authentication | Optional `<selector>._domainkey.<domain>` public key presence (`--dkim-selector`) |
| `tls_cert` | Web & Transport | Public X.509 certificate validity, TLS protocol version, expiry (<30 days warns, expired fails) |
| `https_redirect` | Web & Transport | Single `GET http://<domain>/` verifying 301/302/307/308 redirect to `https://` on the same domain (another host warns) |
| `header_hsts` | HTTP Security Headers | `Strict-Transport-Security` header with `max-age > 0` |
| `header_csp` | HTTP Security Headers | `Content-Security-Policy` header presence |
| `header_x_content_type_options` | HTTP Security Headers | `X-Content-Type-Options: nosniff` |

## Quick Start

Requires **Python 3.10+** (pure standard library — zero `pip install` needed).

```powershell
# Print normalized JSON to stdout
python -m domain_health example.com

# Include an optional DKIM selector and write JSON + 1-page HTML Executive Scorecard
python -m domain_health example.com --dkim-selector google --out output/example.json --report-html output/scorecard.html

# Strict mode (exit 1 on warnings as well as failures)
python -m domain_health example.com --strict
```

### Exit Codes

- `0`: All evaluated checks passed (or only warnings when `--strict` is not set).
- `1`: One or more checks failed (or warnings present with `--strict`).
- `2`: Invalid CLI arguments, malformed domain/selector, or refused output overwrite.

> **Platform Note (Windows TLS Trust Store):** `tls_cert` uses Python's standard `ssl.create_default_context()`, which validates against the operating system's local CA store without performing browser-style AIA intermediate-certificate fetching. On Windows machines that have not cached a site's intermediate CA yet (observed with `example.com`), `tls_cert` can report a local verification failure on a certificate browsers accept; Linux runners with a full CA bundle (`ca-certificates`) do not have that cache dependency.

## Running Offline Unit Tests

All unit tests mock DNS, TLS, and HTTP responses completely offline (`0` network calls, `$0` cost):

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```

## Project Layout

```text
domain-health-check/
├── domain_health/
│   ├── checks.py        # Read-only public MX/SPF/DMARC/DKIM/TLS/HTTPS/header checks
│   ├── cli.py           # CLI parser, safe file output guards, exit codes
│   ├── dns_client.py    # Pure-stdlib DNS-over-HTTPS (DoH) client
│   ├── models.py        # Normalized CheckResult, ScoreSummary, DomainReport dataclasses
│   └── scorecard.py     # Self-contained 1-page plain-English HTML scorecard (XSS-escaped)
├── tests/
│   └── test_domain_health.py  # Offline mocked unit test suite
├── .github/workflows/
│   ├── ci.yml           # SHA-pinned Python unit test CI
│   └── security.yml     # SHA-pinned Gitleaks, Semgrep, and Trivy security gates
├── domain_health_check.py
├── pyproject.toml
└── LICENSE              # MIT
```

## License

MIT License — see [LICENSE](LICENSE).
