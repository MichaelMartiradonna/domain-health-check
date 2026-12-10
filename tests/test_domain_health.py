"""Comprehensive offline mocked unit tests for domain-health-check (0 network calls)."""

from __future__ import annotations

import datetime as dt
import http.client
import io
import json
import ssl
import tempfile
import unittest
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from domain_health import checks as checks_mod
from domain_health import dns_client as dns_mod
from domain_health.checks import (
    HttpProbeResult,
    TlsCertInfo,
    is_same_site_host,
    normalize_dkim_selector,
    normalize_domain,
    run_domain_health_check,
)
from domain_health.cli import main as cli_main
from domain_health.dns_client import DnsLookupError, DohDnsClient, unquote_txt_record
from domain_health.scorecard import render_html_scorecard

FIXED_NOW = dt.datetime(2026, 12, 6, 12, 0, 0, tzinfo=dt.timezone.utc)


class FakeDnsResolver:
    """Deterministic in-memory DNS responder for offline unit tests."""

    def __init__(self, records: dict[tuple[str, str], list[str] | Exception]) -> None:
        self.records = {(name.lower(), rtype.upper()): val for (name, rtype), val in records.items()}

    def query(self, name: str, record_type: str) -> list[str]:
        key = (name.lower(), record_type.upper())
        value = self.records.get(key, [])
        if isinstance(value, Exception):
            raise value
        return list(value)


def _healthy_resolver(domain: str = "example.com", selector: str = "google") -> FakeDnsResolver:
    return FakeDnsResolver(
        {
            (domain, "MX"): ["1 aspmx.l.google.com.", "5 alt1.aspmx.l.google.com."],
            (domain, "TXT"): ["v=spf1 include:_spf.google.com -all"],
            (f"_dmarc.{domain}", "TXT"): [f"v=DMARC1; p=reject; rua=mailto:dmarc@{domain}"],
            (f"{selector}._domainkey.{domain}", "TXT"): ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"],
        }
    )


def _healthy_tls(domain: str) -> TlsCertInfo:
    return TlsCertInfo(
        subject_cn=domain,
        issuer_cn="Let's Encrypt R11",
        not_after_utc="2027-03-01T00:00:00Z",
        days_remaining=84,
        protocol_version="TLSv1.3",
        sans=(domain, f"www.{domain}"),
    )


def _healthy_http(url: str, *, follow_redirects: bool = False) -> HttpProbeResult:
    if url.startswith("http://") and not follow_redirects:
        return HttpProbeResult(
            url=url,
            final_url=url,
            status_code=301,
            headers={"location": url.replace("http://", "https://", 1)},
        )
    return HttpProbeResult(
        url=url,
        final_url=url,
        status_code=200,
        headers={
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
        },
    )


class DomainNormalizationTests(unittest.TestCase):
    def test_valid_domains_normalize_lowercase_and_strip_trailing_dot(self) -> None:
        self.assertEqual(normalize_domain("  Example.COM. "), "example.com")
        self.assertEqual(normalize_domain("sub-1.clinic.example.org"), "sub-1.clinic.example.org")

    def test_rejects_urls_ips_emails_and_invalid_labels(self) -> None:
        bad_inputs = [
            "",
            "   ",
            "https://example.com",
            "example.com/path",
            "user@example.com",
            "example.com:443",
            "192.168.1.1",
            "localhost",
            "-bad.example.com",
            "bad label.com",
            "example.123",
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    normalize_domain(bad)

    def test_dkim_selector_validation(self) -> None:
        self.assertIsNone(normalize_dkim_selector(None))
        self.assertIsNone(normalize_dkim_selector("   "))
        self.assertEqual(normalize_dkim_selector("Selector1"), "selector1")
        with self.assertRaises(ValueError):
            normalize_dkim_selector("bad..selector")
        with self.assertRaises(ValueError):
            normalize_dkim_selector("bad selector")

    def test_unquote_txt_record_joins_multi_chunk_spf(self) -> None:
        raw = '"v=spf1 include:_spf.google.com " "include:spf.protection.outlook.com -all"'
        self.assertEqual(
            unquote_txt_record(raw),
            "v=spf1 include:_spf.google.com include:spf.protection.outlook.com -all",
        )


class DomainHealthChecksTests(unittest.TestCase):
    def test_all_healthy_with_dkim_scores_100_grade_a(self) -> None:
        report = run_domain_health_check(
            "example.com",
            dkim_selector="google",
            resolver=_healthy_resolver(),
            tls_fetcher=_healthy_tls,
            http_fetcher=_healthy_http,
            now_utc=FIXED_NOW,
        )
        self.assertEqual(report.domain, "example.com")
        self.assertEqual(report.scope, "public_records_only")
        self.assertEqual(report.summary.score, 100)
        self.assertEqual(report.summary.grade, "A")
        self.assertEqual(report.summary.overall_status, "pass")
        self.assertEqual(report.summary.passed, 9)
        self.assertEqual(report.summary.warned, 0)
        self.assertEqual(report.summary.failed, 0)
        self.assertEqual(report.summary.skipped, 0)

    def test_optional_dkim_skipped_when_not_provided(self) -> None:
        report = run_domain_health_check(
            "example.com",
            resolver=_healthy_resolver(),
            tls_fetcher=_healthy_tls,
            http_fetcher=_healthy_http,
            now_utc=FIXED_NOW,
        )
        by_id = {c.id: c for c in report.checks}
        self.assertEqual(by_id["email_dkim"].status, "skipped")
        self.assertEqual(report.summary.skipped, 1)
        self.assertEqual(report.summary.evaluated, 8)
        self.assertEqual(report.summary.score, 100)

    def test_spf_edge_cases_multiple_plus_all_and_lookup_limit(self) -> None:
        cases = [
            (["v=spf1 include:a.example -all", "v=spf1 include:b.example -all"], "fail", "2 SPF records"),
            (["v=spf1 +all"], "fail", "+all"),
            (["v=spf1 ?all"], "warn", "?all"),
            (
                ["v=spf1 " + " ".join(f"include:s{i}.example" for i in range(11)) + " -all"],
                "warn",
                "11 direct DNS-lookup",
            ),
            (["v=spf1 include:_spf.google.com ~all"], "pass", "softfail"),
        ]
        for txt_list, expected_status, snippet in cases:
            with self.subTest(txt_list=txt_list):
                resolver = FakeDnsResolver(
                    {
                        ("example.com", "MX"): ["10 mail.example.com."],
                        ("example.com", "TXT"): txt_list,
                        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=quarantine; rua=mailto:d@example.com"],
                    }
                )
                report = run_domain_health_check(
                    "example.com",
                    resolver=resolver,
                    tls_fetcher=_healthy_tls,
                    http_fetcher=_healthy_http,
                    now_utc=FIXED_NOW,
                )
                spf = next(c for c in report.checks if c.id == "email_spf")
                self.assertEqual(spf.status, expected_status)
                self.assertIn(snippet, spf.summary)

    def test_dmarc_missing_and_monitoring_none_and_revoked_dkim(self) -> None:
        resolver = FakeDnsResolver(
            {
                ("example.com", "MX"): ["0 ."],  # Null MX -> warn
                ("example.com", "TXT"): [],  # Missing SPF -> fail
                ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"],  # Monitoring -> warn
                ("s1._domainkey.example.com", "TXT"): ["v=DKIM1; p="],  # Revoked key -> fail
            }
        )
        report = run_domain_health_check(
            "example.com",
            dkim_selector="s1",
            resolver=resolver,
            tls_fetcher=_healthy_tls,
            http_fetcher=_healthy_http,
            now_utc=FIXED_NOW,
        )
        by_id = {c.id: c for c in report.checks}
        self.assertEqual(by_id["dns_mx"].status, "warn")
        self.assertEqual(by_id["email_spf"].status, "fail")
        self.assertEqual(by_id["email_dmarc"].status, "warn")
        self.assertEqual(by_id["email_dkim"].status, "fail")
        self.assertEqual(report.summary.overall_status, "fail")

    def test_tls_expiring_soon_expired_and_ssl_error(self) -> None:
        def soon_tls(domain: str) -> TlsCertInfo:
            return TlsCertInfo(domain, "CA", "2026-12-20T00:00:00Z", 14, "TLSv1.3")

        def expired_tls(domain: str) -> TlsCertInfo:
            return TlsCertInfo(domain, "CA", "2026-11-01T00:00:00Z", -35, "TLSv1.2")

        def broken_tls(domain: str) -> TlsCertInfo:
            raise ssl.SSLCertVerificationError("hostname mismatch")

        for fn, expected in ((soon_tls, "warn"), (expired_tls, "fail"), (broken_tls, "fail")):
            with self.subTest(expected=expected):
                report = run_domain_health_check(
                    "example.com",
                    resolver=_healthy_resolver(),
                    tls_fetcher=fn,
                    http_fetcher=_healthy_http,
                    now_utc=FIXED_NOW,
                )
                tls = next(c for c in report.checks if c.id == "tls_cert")
                self.assertEqual(tls.status, expected)

    def test_missing_https_redirect_and_missing_security_headers(self) -> None:
        def weak_http(url: str, *, follow_redirects: bool = False) -> HttpProbeResult:
            return HttpProbeResult(
                url=url,
                final_url=url,
                status_code=200,
                headers={"x-content-type-options": "wrong-value"},
            )

        report = run_domain_health_check(
            "example.com",
            resolver=_healthy_resolver(),
            tls_fetcher=_healthy_tls,
            http_fetcher=weak_http,
            now_utc=FIXED_NOW,
        )
        by_id = {c.id: c for c in report.checks}
        self.assertEqual(by_id["https_redirect"].status, "fail")
        self.assertEqual(by_id["header_hsts"].status, "warn")
        self.assertEqual(by_id["header_csp"].status, "warn")
        self.assertEqual(by_id["header_x_content_type_options"].status, "warn")

    def test_dns_lookup_error_fails_closed_per_check(self) -> None:
        resolver = FakeDnsResolver(
            {
                ("example.com", "MX"): DnsLookupError("resolver timeout"),
                ("example.com", "TXT"): DnsLookupError("resolver timeout"),
                ("_dmarc.example.com", "TXT"): DnsLookupError("resolver timeout"),
            }
        )
        report = run_domain_health_check(
            "example.com",
            resolver=resolver,
            tls_fetcher=_healthy_tls,
            http_fetcher=_healthy_http,
            now_utc=FIXED_NOW,
        )
        by_id = {c.id: c for c in report.checks}
        self.assertEqual(by_id["dns_mx"].status, "fail")
        self.assertEqual(by_id["email_spf"].status, "fail")
        self.assertEqual(by_id["email_dmarc"].status, "fail")


class HtmlScorecardTests(unittest.TestCase):
    def test_html_scorecard_escapes_untrusted_records_and_headers(self) -> None:
        evil_resolver = FakeDnsResolver(
            {
                ("example.com", "MX"): ["10 mail.example.com."],
                ("example.com", "TXT"): ['v=spf1 include:<script>alert("xss")</script> -all'],
                ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
            }
        )

        def evil_http(url: str, *, follow_redirects: bool = False) -> HttpProbeResult:
            if url.startswith("http://"):
                return HttpProbeResult(url, url, 301, {"location": "https://example.com/"})
            return HttpProbeResult(
                url,
                url,
                200,
                {
                    "strict-transport-security": "max-age=31536000",
                    "content-security-policy": "default-src 'self'; <img src=x onerror=alert(1)>",
                    "x-content-type-options": "nosniff",
                },
            )

        report = run_domain_health_check(
            "example.com",
            resolver=evil_resolver,
            tls_fetcher=_healthy_tls,
            http_fetcher=evil_http,
            now_utc=FIXED_NOW,
        )
        html_doc = render_html_scorecard(report)
        self.assertIn("<!DOCTYPE html>", html_doc)
        self.assertIn("Read-Only, Non-Intrusive Notice", html_doc)
        self.assertNotIn("<script>alert", html_doc)
        self.assertNotIn("<img src=x", html_doc)
        self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", html_doc)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html_doc)


class CliTests(unittest.TestCase):
    def test_cli_writes_json_and_html_and_respects_exit_codes(self) -> None:
        report = run_domain_health_check(
            "example.com",
            dkim_selector="google",
            resolver=_healthy_resolver(),
            tls_fetcher=_healthy_tls,
            http_fetcher=_healthy_http,
            now_utc=FIXED_NOW,
        )
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "scorecard.html"
            with mock.patch("domain_health.cli.run_domain_health_check", return_value=report):
                code = cli_main(
                    [
                        "example.com",
                        "--dkim-selector",
                        "google",
                        "--out",
                        str(json_path),
                        "--report-html",
                        str(html_path),
                    ]
                )
            self.assertEqual(code, 0)
            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["domain"], "example.com")
            self.assertEqual(parsed["summary"]["grade"], "A")
            self.assertIn("Healthy Public Posture", html_path.read_text(encoding="utf-8"))

            # Refuses to overwrite without --overwrite
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                code2 = cli_main(["example.com", "--report-html", str(html_path)])
            self.assertEqual(code2, 2)
            self.assertIn("already exists", err_buf.getvalue())

    def test_cli_exits_2_on_invalid_domain_and_bad_report_suffix(self) -> None:
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            self.assertEqual(cli_main(["https://example.com"]), 2)
        self.assertIn("bare domain", err_buf.getvalue())

        with tempfile.TemporaryDirectory() as tmp:
            bad_html = Path(tmp) / "scorecard.txt"
            err_buf2 = io.StringIO()
            with redirect_stderr(err_buf2):
                self.assertEqual(cli_main(["example.com", "--report-html", str(bad_html)]), 2)
            self.assertIn(".html", err_buf2.getvalue())

    def test_cli_exits_1_on_failure_and_strict_warning(self) -> None:
        warn_report = run_domain_health_check(
            "example.com",
            resolver=FakeDnsResolver(
                {
                    ("example.com", "MX"): ["10 mail.example.com."],
                    ("example.com", "TXT"): ["v=spf1 include:_spf.google.com -all"],
                    ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"],
                }
            ),
            tls_fetcher=_healthy_tls,
            http_fetcher=_healthy_http,
            now_utc=FIXED_NOW,
        )
        out_buf = io.StringIO()
        with mock.patch("domain_health.cli.run_domain_health_check", return_value=warn_report):
            with redirect_stdout(out_buf):
                self.assertEqual(cli_main(["example.com"]), 0)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["example.com", "--strict"]), 1)


class EdgeCaseTests(unittest.TestCase):
    """Edge cases found in the 2026-12-09 pre-push review."""

    def _report(self, resolver=None, http_fetcher=_healthy_http):
        return run_domain_health_check(
            "example.com",
            resolver=resolver or _healthy_resolver(),
            tls_fetcher=_healthy_tls,
            http_fetcher=http_fetcher,
            now_utc=FIXED_NOW,
        )

    def test_spf_redirect_without_all_passes_with_delegation_note(self) -> None:
        resolver = FakeDnsResolver(
            {
                ("example.com", "MX"): ["10 mail.example.com."],
                ("example.com", "TXT"): ["v=spf1 redirect=_spf.google.com"],
                ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
            }
        )
        spf = next(c for c in self._report(resolver).checks if c.id == "email_spf")
        self.assertEqual(spf.status, "pass")
        self.assertEqual(spf.evidence["redirect"], "_spf.google.com")
        self.assertIn("does not follow redirect=", spf.recommendation)

    def test_dmarc_partial_pct_warns(self) -> None:
        for pct, expected in (("0", "warn"), ("50", "warn"), ("100", "pass")):
            with self.subTest(pct=pct):
                resolver = FakeDnsResolver(
                    {
                        ("example.com", "MX"): ["10 mail.example.com."],
                        ("example.com", "TXT"): ["v=spf1 -all"],
                        ("_dmarc.example.com", "TXT"): [f"v=DMARC1; p=quarantine; pct={pct}; rua=mailto:d@example.com"],
                    }
                )
                dmarc = next(c for c in self._report(resolver).checks if c.id == "email_dmarc")
                self.assertEqual(dmarc.status, expected)

    def test_https_redirect_to_other_host_warns_but_www_passes(self) -> None:
        def make(location: str):
            def fetch(url: str, *, follow_redirects: bool = False) -> HttpProbeResult:
                if url.startswith("http://"):
                    return HttpProbeResult(url, url, 301, {"location": location})
                return _healthy_http(url, follow_redirects=follow_redirects)
            return fetch

        cases = (
            ("https://other-site.example/", "warn"),
            ("https://example.com.evil.example/", "warn"),
            ("https://www.example.com/", "pass"),
            ("https://example.com/", "pass"),
        )
        for location, expected in cases:
            with self.subTest(location=location):
                check = next(c for c in self._report(http_fetcher=make(location)).checks if c.id == "https_redirect")
                self.assertEqual(check.status, expected)

    def test_same_site_host_rules(self) -> None:
        self.assertTrue(is_same_site_host("example.com", "example.com"))
        self.assertTrue(is_same_site_host("WWW.Example.com.", "example.com"))
        self.assertTrue(is_same_site_host("example.com", "www.example.com"))
        self.assertFalse(is_same_site_host("notexample.com", "example.com"))
        self.assertFalse(is_same_site_host("example.com.evil.example", "example.com"))
        self.assertFalse(is_same_site_host(None, "example.com"))

    def test_header_redirects_followed_only_to_same_site_https(self) -> None:
        handler = checks_mod._SameSiteHttpsRedirectHandler("example.com")
        req = urllib.request.Request("https://example.com/")
        follow = handler.redirect_request(req, None, 301, "Moved", {}, "https://www.example.com/home")
        self.assertIsNotNone(follow)
        self.assertEqual(follow.full_url, "https://www.example.com/home")
        self.assertIsNone(handler.redirect_request(req, None, 301, "Moved", {}, "http://example.com/"))
        self.assertIsNone(handler.redirect_request(req, None, 302, "Found", {}, "https://other-site.example/"))

    def test_unfollowed_redirect_is_noted_in_header_evidence(self) -> None:
        def fetch(url: str, *, follow_redirects: bool = False) -> HttpProbeResult:
            if url.startswith("http://"):
                return HttpProbeResult(url, url, 301, {"location": "https://example.com/"})
            return HttpProbeResult(url, url, 301, {"location": "https://other-site.example/"})

        hsts = next(c for c in self._report(http_fetcher=fetch).checks if c.id == "header_hsts")
        self.assertEqual(hsts.evidence["redirect_not_followed"], "https://other-site.example/")

    def test_doh_client_falls_back_on_bad_body_and_http_errors(self) -> None:
        class FakeResp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        good = json.dumps({"Status": 0, "Answer": [{"type": 15, "data": "10 mail.example.com."}]}).encode()
        responses = iter([FakeResp(bytes([0xFF, 0xFE]) + b" not utf-8"), FakeResp(good)])
        client = DohDnsClient(endpoints=("https://a.example/dns", "https://b.example/dns"))
        with mock.patch.object(dns_mod.urllib.request, "urlopen", side_effect=lambda *a, **k: next(responses)):
            self.assertEqual(client.query("example.com", "MX"), ["10 mail.example.com."])

        def incomplete(*args, **kwargs):
            raise http.client.IncompleteRead(b"")

        with mock.patch.object(dns_mod.urllib.request, "urlopen", side_effect=incomplete):
            with self.assertRaises(DnsLookupError):
                client.query("example.com", "MX")


if __name__ == "__main__":
    unittest.main()
