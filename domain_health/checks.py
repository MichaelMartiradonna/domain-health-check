"""Read-only public domain health checks (DNS MX/SPF/DMARC/DKIM, TLS, HTTPS, HTTP headers).

Strictly checks public DNS records, public TLS handshakes, and public HTTP/HTTPS
response headers on port 80/443. Performs zero port scanning, zero brute-forcing,
and zero authenticated or intrusive probing.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Callable

from .dns_client import DnsLookupError, DnsResolver, DohDnsClient
from .models import CheckResult, DomainReport, ScoreSummary

SCHEMA_VERSION = "1.0"
DEFAULT_TIMEOUT = 8.0
TLS_WARN_DAYS = 30
SPF_MAX_DNS_LOOKUPS = 10

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SELECTOR_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_HSTS_MAX_AGE_RE = re.compile(r"(?:^|;)\s*max-age\s*=\s*(\d+)", re.IGNORECASE)


@dataclass(frozen=True)
class TlsCertInfo:
    """Normalized public TLS certificate details."""

    subject_cn: str
    issuer_cn: str
    not_after_utc: str
    days_remaining: int
    protocol_version: str
    sans: tuple[str, ...] = ()


@dataclass(frozen=True)
class HttpProbeResult:
    """Normalized response from a single read-only HTTP/HTTPS GET request."""

    url: str
    final_url: str
    status_code: int
    headers: dict[str, str]  # lowercase header names


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevents urllib from automatically following 3xx responses."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, D401
        return None


def is_same_site_host(host: str | None, domain: str) -> bool:
    """True when `host` is the scanned domain or one of its subdomains (e.g. www.<domain>).

    A scan of www.<domain> also accepts the bare <domain> and its subdomains.
    """
    if not host:
        return False
    candidate = host.lower().rstrip(".")
    roots = {domain}
    if domain.startswith("www.") and domain.count(".") >= 2:
        roots.add(domain[4:])
    return any(candidate == root or candidate.endswith("." + root) for root in roots)


class _SameSiteHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follows redirects only to HTTPS URLs on the scanned domain or its subdomains.

    Any other redirect (plain HTTP, or another host) is not followed, so header checks
    never leave the scanned site and never read headers from an unencrypted response.
    """

    def __init__(self, domain: str) -> None:
        super().__init__()
        self.domain = domain

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        target = urllib.parse.urlparse(urllib.parse.urljoin(req.full_url, newurl))
        if target.scheme != "https" or not is_same_site_host(target.hostname, self.domain):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def normalize_domain(raw_domain: str) -> str:
    """Validate and normalize a public domain name (fail closed on URLs, IPs, or invalid chars)."""
    if not isinstance(raw_domain, str):
        raise ValueError("Domain must be a string.")
    candidate = raw_domain.strip().lower().rstrip(".")
    if not candidate:
        raise ValueError("Domain cannot be empty.")
    if "://" in candidate or "/" in candidate or "@" in candidate or ":" in candidate or " " in candidate:
        raise ValueError(
            "Provide a bare domain name (e.g. 'example.com'), not a URL, email address, or host:port."
        )
    if len(candidate) > 253:
        raise ValueError("Domain name exceeds 253 characters.")
    if _IPV4_RE.match(candidate):
        raise ValueError("Provide a domain name, not an IP address.")

    labels = candidate.split(".")
    if len(labels) < 2:
        raise ValueError("Domain must include a top-level domain (e.g. 'example.com').")
    if labels[-1].isdigit():
        raise ValueError("Top-level domain cannot be all numeric.")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise ValueError(f"Invalid DNS label {label!r} in domain {raw_domain!r}.")
    return candidate


def normalize_dkim_selector(raw_selector: str | None) -> str | None:
    """Validate an optional DKIM selector label."""
    if raw_selector is None:
        return None
    selector = raw_selector.strip().lower()
    if not selector:
        return None
    if not _SELECTOR_RE.match(selector) or ".." in selector:
        raise ValueError(f"Invalid DKIM selector {raw_selector!r}.")
    return selector


def _extract_rdn_field(rdn_tuples: tuple, field_name: str) -> str:
    for rdn in rdn_tuples or ():
        for key, value in rdn:
            if key == field_name:
                return str(value)
    return ""


def fetch_tls_cert(
    domain: str,
    timeout: float = DEFAULT_TIMEOUT,
    now_utc: dt.datetime | None = None,
) -> TlsCertInfo:
    """Perform a read-only TLS handshake on port 443 and parse the public certificate."""
    context = ssl.create_default_context()
    with socket.create_connection((domain, 443), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as tls_sock:
            cert = tls_sock.getpeercert()
            protocol = tls_sock.version() or "unknown"

    if not cert or "notAfter" not in cert:
        raise ssl.SSLError("Server did not present a valid X.509 certificate.")

    expiry_ts = ssl.cert_time_to_seconds(cert["notAfter"])
    expiry_dt = dt.datetime.fromtimestamp(expiry_ts, tz=dt.timezone.utc)
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    days_remaining = int((expiry_dt - now).total_seconds() // 86400)

    subject_cn = _extract_rdn_field(cert.get("subject", ()), "commonName")
    issuer_cn = _extract_rdn_field(cert.get("issuer", ()), "commonName") or _extract_rdn_field(
        cert.get("issuer", ()), "organizationName"
    )
    sans = tuple(val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS")

    return TlsCertInfo(
        subject_cn=subject_cn or domain,
        issuer_cn=issuer_cn or "Unknown Issuer",
        not_after_utc=expiry_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        days_remaining=days_remaining,
        protocol_version=protocol,
        sans=sans,
    )


def fetch_http_response(
    url: str,
    *,
    follow_redirects: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
    allowed_domain: str | None = None,
) -> HttpProbeResult:
    """Perform a single read-only HTTP/HTTPS GET request and return status + lowercase headers.

    With follow_redirects=True, redirects are followed only to HTTPS URLs on `allowed_domain`
    (or the request URL's own host when not given) and its subdomains.
    """
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "domain-health-check/0.1 (read-only public check)"},
        method="GET",
    )
    if follow_redirects:
        site = allowed_domain or (parsed.hostname or "")
        opener = urllib.request.build_opener(_SameSiteHttpsRedirectHandler(site))
    else:
        opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return HttpProbeResult(
                url=url,
                final_url=resp.geturl(),
                status_code=int(resp.status),
                headers=headers,
            )
    except urllib.error.HTTPError as err:
        headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        final_url = err.geturl() or url
        err.close()
        return HttpProbeResult(
            url=url,
            final_url=final_url,
            status_code=int(err.code),
            headers=headers,
        )


def check_mx(domain: str, resolver: DnsResolver) -> CheckResult:
    """Check public DNS MX records."""
    try:
        records = resolver.query(domain, "MX")
    except DnsLookupError as exc:
        return CheckResult(
            id="dns_mx",
            category="Email Deliverability",
            title="DNS MX Records",
            status="fail",
            summary=f"Could not query MX records ({exc}).",
            business_impact="Unable to confirm where incoming business email is delivered.",
            recommendation="Verify your public DNS provider is reachable and has valid MX records.",
            evidence={"error": str(exc)},
        )

    if not records:
        return CheckResult(
            id="dns_mx",
            category="Email Deliverability",
            title="DNS MX Records",
            status="fail",
            summary="No public MX records found.",
            business_impact="Emails sent to addresses at this domain may bounce or fail to arrive.",
            recommendation="Publish MX records from your email host (e.g. Google Workspace or Microsoft 365), or publish a Null MX ('0 .') if this domain never receives email.",
            evidence={"mx_records": []},
        )

    cleaned = [rec.strip() for rec in records if rec.strip()]
    if len(cleaned) == 1 and cleaned[0] in ("0 .", "0"):
        return CheckResult(
            id="dns_mx",
            category="Email Deliverability",
            title="DNS MX Records",
            status="warn",
            summary="Null MX record ('0 .') published — domain explicitly does not accept mail.",
            business_impact="Inbound email is intentionally disabled for this domain.",
            recommendation="No action needed if this is a web-only domain; otherwise configure your mail provider's MX records.",
            evidence={"mx_records": cleaned, "null_mx": True},
        )

    return CheckResult(
        id="dns_mx",
        category="Email Deliverability",
        title="DNS MX Records",
        status="pass",
        summary=f"Found {len(cleaned)} public MX record(s).",
        business_impact="Mail servers know where to deliver incoming email for this domain.",
        recommendation="No immediate action needed.",
        evidence={"mx_records": cleaned},
    )


def _count_spf_lookups(spf_record: str) -> int:
    tokens = spf_record.lower().split()
    count = 0
    for token in tokens[1:]:
        bare = token.lstrip("+-~?")
        if (
            bare.startswith("include:")
            or bare.startswith("redirect=")
            or bare.startswith("exists:")
            or bare == "a"
            or bare.startswith("a:")
            or bare.startswith("a/")
            or bare == "mx"
            or bare.startswith("mx:")
            or bare.startswith("mx/")
            or bare == "ptr"
            or bare.startswith("ptr:")
        ):
            count += 1
    return count


def check_spf(domain: str, resolver: DnsResolver) -> CheckResult:
    """Check public SPF TXT record on the root domain."""
    try:
        txt_records = resolver.query(domain, "TXT")
    except DnsLookupError as exc:
        return CheckResult(
            id="email_spf",
            category="Email Authentication",
            title="SPF Record",
            status="fail",
            summary=f"Could not query TXT records for SPF ({exc}).",
            business_impact="Receiving mail servers cannot verify which servers are authorized to send your email.",
            recommendation="Check DNS availability and publish a single valid SPF TXT record.",
            evidence={"error": str(exc)},
        )

    spf_records = [r for r in txt_records if r.lower().startswith("v=spf1") and (len(r) == 6 or r[6] == " ")]
    if not spf_records:
        return CheckResult(
            id="email_spf",
            category="Email Authentication",
            title="SPF Record",
            status="fail",
            summary="No SPF record published.",
            business_impact="Your legitimate emails are more likely to land in spam, and scammers can more easily forge emails from your domain.",
            recommendation="Publish one TXT record at the root domain listing your authorized mail senders and ending with '~all' or '-all'.",
            evidence={"spf_records": []},
        )

    if len(spf_records) > 1:
        return CheckResult(
            id="email_spf",
            category="Email Authentication",
            title="SPF Record",
            status="fail",
            summary=f"Found {len(spf_records)} SPF records (RFC 7208 allows at most one).",
            business_impact="Multiple SPF records cause a permanent SPF error (PermError), hurting email deliverability.",
            recommendation="Merge all authorized senders into a single 'v=spf1 ...' TXT record and remove the duplicates.",
            evidence={"spf_records": spf_records},
        )

    record = spf_records[0]
    tokens = record.lower().split()
    lookup_count = _count_spf_lookups(record)
    all_mechanism = next((t for t in tokens if t in ("-all", "~all", "?all", "+all", "all")), None)

    if all_mechanism in ("+all", "all"):
        return CheckResult(
            id="email_spf",
            category="Email Authentication",
            title="SPF Record",
            status="fail",
            summary="SPF record uses '+all' (allows any server on the internet to send as your domain).",
            business_impact="Effectively disables SPF protection against email spoofing.",
            recommendation="Replace '+all' with '~all' (softfail) or '-all' (hardfail) after confirming all legitimate senders are listed.",
            evidence={"record": record, "all_mechanism": all_mechanism, "dns_lookups": lookup_count},
        )

    if lookup_count > SPF_MAX_DNS_LOOKUPS:
        return CheckResult(
            id="email_spf",
            category="Email Authentication",
            title="SPF Record",
            status="warn",
            summary=f"SPF record has {lookup_count} direct DNS-lookup mechanisms (RFC limit is {SPF_MAX_DNS_LOOKUPS}).",
            business_impact="Exceeding 10 DNS lookups causes SPF validation failures at Gmail, Outlook, and other providers.",
            recommendation="Remove unused 'include:' entries or flatten/consolidate sending services to stay at or below 10 lookups.",
            evidence={"record": record, "all_mechanism": all_mechanism, "dns_lookups": lookup_count},
        )

    redirect_target = next((t.split("=", 1)[1] for t in tokens if t.startswith("redirect=")), None)
    if all_mechanism is None and redirect_target:
        return CheckResult(
            id="email_spf",
            category="Email Authentication",
            title="SPF Record",
            status="pass",
            summary=f"Single SPF record that hands its policy to {redirect_target} via redirect= ({lookup_count} direct lookup(s)).",
            business_impact="Receiving mail providers apply the policy published at the redirect target.",
            recommendation=f"Confirm the record at {redirect_target} ends with '~all' or '-all' (this tool does not follow redirect=).",
            evidence={"record": record, "all_mechanism": None, "redirect": redirect_target, "dns_lookups": lookup_count},
        )

    if all_mechanism in (None, "?all"):
        return CheckResult(
            id="email_spf",
            category="Email Authentication",
            title="SPF Record",
            status="warn",
            summary=f"SPF record is present but ends with '{all_mechanism or 'no all mechanism'}' (non-enforcing).",
            business_impact="Receiving servers have no clear instruction to flag unauthorized senders.",
            recommendation="Update the SPF record to end with '~all' (softfail) or '-all' (hardfail).",
            evidence={"record": record, "all_mechanism": all_mechanism, "dns_lookups": lookup_count},
        )

    note = "hardfail (-all)" if all_mechanism == "-all" else "softfail (~all)"
    rec = (
        "No immediate action needed."
        if all_mechanism == "-all"
        else "Valid baseline; consider tightening '~all' to '-all' once all sending tools are verified."
    )
    return CheckResult(
        id="email_spf",
        category="Email Authentication",
        title="SPF Record",
        status="pass",
        summary=f"Single valid SPF record published with {note} ({lookup_count} direct lookup(s)).",
        business_impact="Receiving mail providers can verify authorized sending servers for your domain.",
        recommendation=rec,
        evidence={"record": record, "all_mechanism": all_mechanism, "dns_lookups": lookup_count},
    )


def _parse_tag_value_record(record: str) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        item = part.strip()
        if "=" not in item:
            continue
        key, val = item.split("=", 1)
        tags[key.strip().lower()] = val.strip()
    return tags


def check_dmarc(domain: str, resolver: DnsResolver) -> CheckResult:
    """Check public DMARC TXT record at _dmarc.<domain>."""
    dmarc_host = f"_dmarc.{domain}"
    try:
        txt_records = resolver.query(dmarc_host, "TXT")
    except DnsLookupError as exc:
        return CheckResult(
            id="email_dmarc",
            category="Email Authentication",
            title="DMARC Policy",
            status="fail",
            summary=f"Could not query DMARC record at {dmarc_host} ({exc}).",
            business_impact="Unable to verify spoofing protection and bulk-sender compliance.",
            recommendation="Verify DNS availability and publish a valid _dmarc TXT record.",
            evidence={"host": dmarc_host, "error": str(exc)},
        )

    dmarc_records = [r for r in txt_records if r.upper().startswith("V=DMARC1")]
    if not dmarc_records:
        return CheckResult(
            id="email_dmarc",
            category="Email Authentication",
            title="DMARC Policy",
            status="fail",
            summary=f"No DMARC record found at {dmarc_host}.",
            business_impact="Spoofed emails pretending to be your business are not blocked, and Gmail/Yahoo bulk-sender rules require DMARC.",
            recommendation="Publish a TXT record at _dmarc.<domain> starting with 'v=DMARC1; p=none; rua=mailto:dmarc@<domain>' to monitor, then move to 'p=quarantine' or 'p=reject'.",
            evidence={"host": dmarc_host, "dmarc_records": []},
        )

    if len(dmarc_records) > 1:
        return CheckResult(
            id="email_dmarc",
            category="Email Authentication",
            title="DMARC Policy",
            status="fail",
            summary=f"Found {len(dmarc_records)} DMARC records at {dmarc_host} (only one is allowed).",
            business_impact="Duplicate DMARC records cause mail providers to ignore DMARC enforcement.",
            recommendation="Keep a single DMARC TXT record at _dmarc and remove duplicates.",
            evidence={"host": dmarc_host, "dmarc_records": dmarc_records},
        )

    record = dmarc_records[0]
    tags = _parse_tag_value_record(record)
    policy = tags.get("p", "").lower()
    rua = tags.get("rua", "")

    if policy not in ("none", "quarantine", "reject"):
        return CheckResult(
            id="email_dmarc",
            category="Email Authentication",
            title="DMARC Policy",
            status="fail",
            summary=f"DMARC record is missing a valid policy tag ('p={policy or 'missing'}').",
            business_impact="Mail receivers cannot apply a valid DMARC policy to unauthorized emails.",
            recommendation="Set 'p=quarantine' or 'p=reject' (or 'p=none' while collecting initial reports).",
            evidence={"host": dmarc_host, "record": record, "policy": policy},
        )

    if policy == "none":
        return CheckResult(
            id="email_dmarc",
            category="Email Authentication",
            title="DMARC Policy",
            status="warn",
            summary="DMARC is published in monitoring-only mode (p=none).",
            business_impact="Domain spoofing is observed but not blocked or sent to spam yet.",
            recommendation="Review DMARC aggregate reports to confirm legitimate senders pass, then tighten policy to 'p=quarantine' or 'p=reject'.",
            evidence={"host": dmarc_host, "record": record, "policy": policy, "rua": rua},
        )

    pct_raw = tags.get("pct", "").strip()
    if pct_raw.isdigit() and int(pct_raw) < 100:
        pct = int(pct_raw)
        return CheckResult(
            id="email_dmarc",
            category="Email Authentication",
            title="DMARC Policy",
            status="warn",
            summary=f"DMARC policy p={policy} applies to only {pct}% of failing mail (pct={pct}).",
            business_impact=(
                "No spoofed mail is quarantined or rejected yet."
                if pct == 0
                else f"About {100 - pct}% of spoofed mail is still treated as if no policy existed."
            ),
            recommendation="Raise pct to 100 (or remove the pct tag) once reports show legitimate senders pass.",
            evidence={"host": dmarc_host, "record": record, "policy": policy, "pct": pct, "rua": rua},
        )

    if not rua:
        return CheckResult(
            id="email_dmarc",
            category="Email Authentication",
            title="DMARC Policy",
            status="pass",
            summary=f"Enforcing DMARC policy published (p={policy}), but no aggregate report address (rua=) is set.",
            business_impact="Spoofed emails are blocked or quarantined, though you will not receive delivery reports.",
            recommendation="Optional: add 'rua=mailto:...' so you get visibility if a legitimate tool stops authenticating.",
            evidence={"host": dmarc_host, "record": record, "policy": policy, "rua": ""},
        )

    return CheckResult(
        id="email_dmarc",
        category="Email Authentication",
        title="DMARC Policy",
        status="pass",
        summary=f"Enforcing DMARC policy published (p={policy}) with aggregate reporting enabled.",
        business_impact="Unauthorized emails impersonating your domain are quarantined or rejected.",
        recommendation="No immediate action needed.",
        evidence={"host": dmarc_host, "record": record, "policy": policy, "rua": rua},
    )


def check_dkim(domain: str, selector: str | None, resolver: DnsResolver) -> CheckResult:
    """Check optional public DKIM selector TXT record at <selector>._domainkey.<domain>."""
    if not selector:
        return CheckResult(
            id="email_dkim",
            category="Email Authentication",
            title="DKIM Selector (Optional)",
            status="skipped",
            summary="Skipped — no DKIM selector provided.",
            business_impact="DKIM selectors are provider-specific and cannot be enumerated passively without knowing the selector name.",
            recommendation="Re-run with --dkim-selector (e.g. 'google', 'selector1', 'default') when your email provider's selector is known.",
            evidence={"selector": None},
        )

    dkim_host = f"{selector}._domainkey.{domain}"
    try:
        txt_records = resolver.query(dkim_host, "TXT")
    except DnsLookupError as exc:
        return CheckResult(
            id="email_dkim",
            category="Email Authentication",
            title=f"DKIM Selector ({selector})",
            status="fail",
            summary=f"Could not query DKIM record at {dkim_host} ({exc}).",
            business_impact="Unable to verify cryptographic email signing for the supplied selector.",
            recommendation="Confirm the selector name with your email host and check public DNS.",
            evidence={"host": dkim_host, "selector": selector, "error": str(exc)},
        )

    if not txt_records:
        return CheckResult(
            id="email_dkim",
            category="Email Authentication",
            title=f"DKIM Selector ({selector})",
            status="fail",
            summary=f"No DKIM TXT record found at {dkim_host}.",
            business_impact="Emails signed with this selector will fail DKIM authentication.",
            recommendation="Verify the exact selector name in your email admin console and publish the provider's DKIM TXT/CNAME record.",
            evidence={"host": dkim_host, "selector": selector, "records": []},
        )

    for rec in txt_records:
        tags = _parse_tag_value_record(rec)
        if "p" in tags:
            pub_key = tags["p"].strip()
            if not pub_key:
                return CheckResult(
                    id="email_dkim",
                    category="Email Authentication",
                    title=f"DKIM Selector ({selector})",
                    status="fail",
                    summary=f"DKIM key at {dkim_host} is explicitly revoked (empty 'p=' tag).",
                    business_impact="Mail signed with this selector is rejected as revoked.",
                    recommendation="Rotate to an active DKIM selector in your email provider settings.",
                    evidence={"host": dkim_host, "selector": selector, "key_present": False},
                )
            return CheckResult(
                id="email_dkim",
                category="Email Authentication",
                title=f"DKIM Selector ({selector})",
                status="pass",
                summary=f"Active DKIM public key found at {dkim_host}.",
                business_impact="Receiving mail servers can cryptographically verify outbound emails signed with this selector.",
                recommendation="No immediate action needed.",
                evidence={
                    "host": dkim_host,
                    "selector": selector,
                    "version": tags.get("v", "DKIM1"),
                    "key_type": tags.get("k", "rsa"),
                    "key_length_chars": len(pub_key),
                },
            )

    return CheckResult(
        id="email_dkim",
        category="Email Authentication",
        title=f"DKIM Selector ({selector})",
        status="fail",
        summary=f"TXT record at {dkim_host} does not contain a valid DKIM 'p=' public key.",
        business_impact="DKIM signature verification will fail for this selector.",
        recommendation="Republish the exact DKIM record provided by your email service.",
        evidence={"host": dkim_host, "selector": selector, "records": txt_records},
    )


def check_tls_cert(
    domain: str,
    tls_fetcher: Callable[[str], TlsCertInfo] = fetch_tls_cert,
) -> CheckResult:
    """Check public HTTPS TLS certificate validity and days until expiration."""
    try:
        info = tls_fetcher(domain)
    except Exception as exc:  # noqa: BLE001 - network/SSL failures map to fail result
        return CheckResult(
            id="tls_cert",
            category="Web & Transport Security",
            title="TLS Certificate & Expiry",
            status="fail",
            summary=f"TLS handshake or certificate validation failed ({exc}).",
            business_impact="Visitors see a browser security warning ('Not Secure') and may leave before booking or submitting forms.",
            recommendation="Install or renew a valid TLS certificate (e.g. Let's Encrypt / Cloudflare SSL) matching this domain on port 443.",
            evidence={"error": str(exc)},
        )

    evidence = {
        "subject_cn": info.subject_cn,
        "issuer_cn": info.issuer_cn,
        "not_after_utc": info.not_after_utc,
        "days_remaining": info.days_remaining,
        "protocol_version": info.protocol_version,
    }

    if info.days_remaining < 0:
        return CheckResult(
            id="tls_cert",
            category="Web & Transport Security",
            title="TLS Certificate & Expiry",
            status="fail",
            summary=f"TLS certificate expired {abs(info.days_remaining)} day(s) ago ({info.not_after_utc}).",
            business_impact="Browsers block visitors with a full-screen security warning.",
            recommendation="Renew the TLS certificate immediately and verify automated renewal is enabled.",
            evidence=evidence,
        )

    if info.days_remaining < TLS_WARN_DAYS:
        return CheckResult(
            id="tls_cert",
            category="Web & Transport Security",
            title="TLS Certificate & Expiry",
            status="warn",
            summary=f"TLS certificate expires in {info.days_remaining} day(s) ({info.not_after_utc}).",
            business_impact="If auto-renewal is broken, the site will show a browser warning soon.",
            recommendation="Verify automated certificate renewal (ACME / hosting SSL) before expiry.",
            evidence=evidence,
        )

    return CheckResult(
        id="tls_cert",
        category="Web & Transport Security",
        title="TLS Certificate & Expiry",
        status="pass",
        summary=f"Valid TLS certificate ({info.protocol_version}), expires in {info.days_remaining} day(s) ({info.not_after_utc}).",
        business_impact="Site traffic is encrypted and trusted by modern browsers.",
        recommendation="No immediate action needed.",
        evidence=evidence,
    )


def check_https_redirect(
    domain: str,
    http_fetcher: Callable[..., HttpProbeResult] = fetch_http_response,
) -> CheckResult:
    """Check whether plain http://<domain>/ redirects cleanly to https://."""
    http_url = f"http://{domain}/"
    try:
        resp = http_fetcher(http_url, follow_redirects=False)
    except Exception as exc:  # noqa: BLE001
        return CheckResult(
            id="https_redirect",
            category="Web & Transport Security",
            title="HTTP to HTTPS Redirect",
            status="warn",
            summary=f"Port 80 (HTTP) did not respond ({exc}).",
            business_impact="Users typing the bare domain without 'https://' may fail to connect unless their browser upgrades automatically.",
            recommendation="Enable a 301 permanent redirect from http:// to https:// at your web host or CDN (e.g. Cloudflare 'Always Use HTTPS').",
            evidence={"url": http_url, "error": str(exc)},
        )

    location = resp.headers.get("location", "")
    is_redirect = resp.status_code in (301, 302, 307, 308)
    redirects_to_https = location.lower().startswith("https://")
    target_host = urllib.parse.urlparse(location).hostname if redirects_to_https else None

    if is_redirect and redirects_to_https and not is_same_site_host(target_host, domain):
        return CheckResult(
            id="https_redirect",
            category="Web & Transport Security",
            title="HTTP to HTTPS Redirect",
            status="warn",
            summary=f"HTTP redirects to HTTPS on a different host ({target_host}), not on {domain}.",
            business_impact="Visitors leave this domain on their first visit; confirm the other site is yours and intended.",
            recommendation=f"Redirect http://{domain}/ to https://{domain}/ (or https://www.{domain}/) first.",
            evidence={"url": http_url, "status_code": resp.status_code, "location": location},
        )

    if is_redirect and redirects_to_https:
        permanent = resp.status_code in (301, 308)
        return CheckResult(
            id="https_redirect",
            category="Web & Transport Security",
            title="HTTP to HTTPS Redirect",
            status="pass",
            summary=f"HTTP redirects to HTTPS via HTTP {resp.status_code} -> {location}.",
            business_impact="Visitors typing the plain web address are automatically moved to an encrypted connection.",
            recommendation=(
                "No immediate action needed."
                if permanent
                else "Consider changing temporary redirect (302/307) to permanent (301/308)."
            ),
            evidence={"url": http_url, "status_code": resp.status_code, "location": location},
        )

    if is_redirect and location:
        return CheckResult(
            id="https_redirect",
            category="Web & Transport Security",
            title="HTTP to HTTPS Redirect",
            status="fail",
            summary=f"HTTP returned {resp.status_code} redirecting to non-HTTPS target ({location}).",
            business_impact="First-hop traffic remains unencrypted instead of upgrading straight to HTTPS.",
            recommendation="Point the HTTP redirect directly to https://<domain>/.",
            evidence={"url": http_url, "status_code": resp.status_code, "location": location},
        )

    return CheckResult(
        id="https_redirect",
        category="Web & Transport Security",
        title="HTTP to HTTPS Redirect",
        status="fail",
        summary=f"Plain HTTP returned status {resp.status_code} without redirecting to HTTPS.",
        business_impact="Visitors arriving on http:// may view or submit forms over an unencrypted connection.",
        recommendation="Configure a 301 redirect from http:// to https:// on your web server or CDN.",
        evidence={"url": http_url, "status_code": resp.status_code, "location": location},
    )


def check_security_headers(
    domain: str,
    http_fetcher: Callable[..., HttpProbeResult] = fetch_http_response,
) -> list[CheckResult]:
    """Check HSTS, CSP, and X-Content-Type-Options headers on https://<domain>/."""
    https_url = f"https://{domain}/"
    try:
        resp = http_fetcher(https_url, follow_redirects=True)
    except Exception as exc:  # noqa: BLE001
        err_msg = str(exc)
        return [
            CheckResult(
                id="header_hsts",
                category="HTTP Security Headers",
                title="Strict-Transport-Security (HSTS)",
                status="fail",
                summary=f"Could not fetch HTTPS headers ({err_msg}).",
                business_impact="Unable to verify whether browsers enforce HTTPS-only connections.",
                recommendation="Restore HTTPS availability on port 443 and send a Strict-Transport-Security header.",
                evidence={"url": https_url, "error": err_msg},
            ),
            CheckResult(
                id="header_csp",
                category="HTTP Security Headers",
                title="Content-Security-Policy (CSP)",
                status="fail",
                summary=f"Could not fetch HTTPS headers ({err_msg}).",
                business_impact="Unable to verify browser script-injection defenses.",
                recommendation="Restore HTTPS availability and publish a Content-Security-Policy header.",
                evidence={"url": https_url, "error": err_msg},
            ),
            CheckResult(
                id="header_x_content_type_options",
                category="HTTP Security Headers",
                title="X-Content-Type-Options",
                status="fail",
                summary=f"Could not fetch HTTPS headers ({err_msg}).",
                business_impact="Unable to verify MIME-sniffing protection.",
                recommendation="Restore HTTPS availability and send 'X-Content-Type-Options: nosniff'.",
                evidence={"url": https_url, "error": err_msg},
            ),
        ]

    headers = {k.lower(): v for k, v in resp.headers.items()}
    results: list[CheckResult] = []

    # 1. HSTS
    hsts_val = headers.get("strict-transport-security", "").strip()
    match = _HSTS_MAX_AGE_RE.search(hsts_val) if hsts_val else None
    max_age = int(match.group(1)) if match else 0
    if hsts_val and max_age > 0:
        results.append(
            CheckResult(
                id="header_hsts",
                category="HTTP Security Headers",
                title="Strict-Transport-Security (HSTS)",
                status="pass",
                summary=f"HSTS enabled (max-age={max_age}s).",
                business_impact="Browsers remember to connect only over encrypted HTTPS for repeat visitors.",
                recommendation="No immediate action needed."
                if max_age >= 15552000
                else "Consider increasing HSTS max-age to at least 15552000 (6 months) or 31536000 (1 year).",
                evidence={"final_url": resp.final_url, "status_code": resp.status_code, "header": hsts_val},
            )
        )
    else:
        results.append(
            CheckResult(
                id="header_hsts",
                category="HTTP Security Headers",
                title="Strict-Transport-Security (HSTS)",
                status="warn",
                summary="Strict-Transport-Security (HSTS) header is missing or has max-age=0.",
                business_impact="Browsers are not instructed to block accidental plain-HTTP downgrades.",
                recommendation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' once HTTPS is confirmed everywhere.",
                evidence={"final_url": resp.final_url, "status_code": resp.status_code, "header": hsts_val or None},
            )
        )

    # 2. CSP
    csp_val = headers.get("content-security-policy", "").strip()
    if csp_val:
        results.append(
            CheckResult(
                id="header_csp",
                category="HTTP Security Headers",
                title="Content-Security-Policy (CSP)",
                status="pass",
                summary="Content-Security-Policy header is present.",
                business_impact="Limits which scripts and resources browsers may run on your site, reducing XSS risk.",
                recommendation="Review periodically to ensure third-party widgets remain tightly scoped.",
                evidence={"final_url": resp.final_url, "status_code": resp.status_code, "header": csp_val},
            )
        )
    else:
        results.append(
            CheckResult(
                id="header_csp",
                category="HTTP Security Headers",
                title="Content-Security-Policy (CSP)",
                status="warn",
                summary="Content-Security-Policy (CSP) header is not set.",
                business_impact="Browsers have no allow-list restricting unexpected third-party or injected scripts.",
                recommendation="Deploy a starter Content-Security-Policy (begin in Report-Only mode if your site uses embedded booking widgets).",
                evidence={"final_url": resp.final_url, "status_code": resp.status_code, "header": None},
            )
        )

    # 3. X-Content-Type-Options
    xcto_val = headers.get("x-content-type-options", "").strip()
    if xcto_val.lower() == "nosniff":
        results.append(
            CheckResult(
                id="header_x_content_type_options",
                category="HTTP Security Headers",
                title="X-Content-Type-Options",
                status="pass",
                summary="X-Content-Type-Options is set to 'nosniff'.",
                business_impact="Prevents browsers from misinterpreting uploaded or static files as executable scripts.",
                recommendation="No immediate action needed.",
                evidence={"final_url": resp.final_url, "status_code": resp.status_code, "header": xcto_val},
            )
        )
    else:
        results.append(
            CheckResult(
                id="header_x_content_type_options",
                category="HTTP Security Headers",
                title="X-Content-Type-Options",
                status="warn",
                summary=(
                    f"X-Content-Type-Options is '{xcto_val}' (expected 'nosniff')."
                    if xcto_val
                    else "X-Content-Type-Options header is missing."
                ),
                business_impact="Browsers may MIME-sniff file types instead of honoring server content types.",
                recommendation="Add 'X-Content-Type-Options: nosniff' at your web host or CDN.",
                evidence={"final_url": resp.final_url, "status_code": resp.status_code, "header": xcto_val or None},
            )
        )

    unfollowed = headers.get("location") if 300 <= resp.status_code < 400 else None
    if unfollowed:
        # The redirect left the site or dropped to plain HTTP, so it was not followed;
        # the headers above were read from this HTTPS redirect response itself.
        results = [
            dataclasses.replace(r, evidence={**r.evidence, "redirect_not_followed": unfollowed})
            for r in results
        ]
    return results


def compute_summary(checks: list[CheckResult]) -> ScoreSummary:
    """Compute aggregate counts, 0-100 score, letter grade, and overall verdict."""
    passed = sum(1 for c in checks if c.status == "pass")
    warned = sum(1 for c in checks if c.status == "warn")
    failed = sum(1 for c in checks if c.status == "fail")
    skipped = sum(1 for c in checks if c.status == "skipped")
    evaluated = passed + warned + failed

    if evaluated == 0:
        score = 0
    else:
        raw_score = ((passed * 100.0) + (warned * 50.0)) / evaluated
        score = int(raw_score)  # floor so any warning/failure cannot round up to 100

    if score >= 90 and failed == 0:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    if failed > 0:
        overall_status = "fail"
    elif warned > 0:
        overall_status = "warn"
    else:
        overall_status = "pass"

    return ScoreSummary(
        score=score,
        grade=grade,
        overall_status=overall_status,
        passed=passed,
        warned=warned,
        failed=failed,
        skipped=skipped,
        evaluated=evaluated,
    )


def run_domain_health_check(
    domain: str,
    *,
    dkim_selector: str | None = None,
    resolver: DnsResolver | None = None,
    tls_fetcher: Callable[[str], TlsCertInfo] | None = None,
    http_fetcher: Callable[..., HttpProbeResult] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    now_utc: dt.datetime | None = None,
) -> DomainReport:
    """Run all read-only public health checks for `domain` and return a normalized DomainReport."""
    clean_domain = normalize_domain(domain)
    clean_selector = normalize_dkim_selector(dkim_selector)
    now = now_utc or dt.datetime.now(dt.timezone.utc)

    dns = resolver or DohDnsClient(timeout=timeout)
    tls_fn = tls_fetcher or (lambda d: fetch_tls_cert(d, timeout=timeout, now_utc=now))
    http_fn = http_fetcher or (
        lambda url, follow_redirects=False: fetch_http_response(
            url, follow_redirects=follow_redirects, timeout=timeout, allowed_domain=clean_domain
        )
    )

    checks: list[CheckResult] = [
        check_mx(clean_domain, dns),
        check_spf(clean_domain, dns),
        check_dmarc(clean_domain, dns),
        check_dkim(clean_domain, clean_selector, dns),
        check_tls_cert(clean_domain, tls_fetcher=tls_fn),
        check_https_redirect(clean_domain, http_fetcher=http_fn),
        *check_security_headers(clean_domain, http_fetcher=http_fn),
    ]

    summary = compute_summary(checks)
    return DomainReport(
        schema_version=SCHEMA_VERSION,
        domain=clean_domain,
        scanned_at_utc=now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        scope="public_records_only",
        dkim_selector=clean_selector,
        summary=summary,
        checks=checks,
    )
