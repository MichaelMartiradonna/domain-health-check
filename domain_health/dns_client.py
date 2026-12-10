"""Pure-stdlib DNS-over-HTTPS (DoH) client for read-only public DNS lookups.

Uses standard HTTPS JSON queries (RFC 8484 / JSON API) against public DoH resolvers
so the CLI has zero third-party runtime dependencies and works reliably behind
restrictive networks while remaining trivial to mock in offline unit tests.
"""

from __future__ import annotations

import http.client
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Protocol

DEFAULT_DOH_ENDPOINTS = (
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
)

DNS_RECORD_TYPE_CODES = {
    "A": 1,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
}


class DnsLookupError(RuntimeError):
    """Raised when public DNS records cannot be queried."""


class DnsResolver(Protocol):
    """Protocol for read-only public DNS record queries."""

    def query(self, name: str, record_type: str) -> list[str]:
        """Return raw record strings for `name` and `record_type` (e.g. 'MX', 'TXT')."""
        ...


def unquote_txt_record(raw: str) -> str:
    """Join RFC-quoted TXT chunks (e.g. '\"v=spf1 \" \"include:a\"' -> 'v=spf1 include:a')."""
    text = raw.strip()
    if not text.startswith('"'):
        return text
    chunks = re.findall(r'"((?:\\.|[^"\\])*)"', text)
    if not chunks:
        return text.strip('"')
    joined = "".join(chunks)
    return joined.replace('\\"', '"').replace("\\\\", "\\")


class DohDnsClient:
    """Read-only DNS-over-HTTPS JSON resolver using Python stdlib only."""

    def __init__(
        self,
        endpoints: tuple[str, ...] = DEFAULT_DOH_ENDPOINTS,
        timeout: float = 8.0,
        user_agent: str = "domain-health-check/0.1 (read-only public check)",
    ) -> None:
        self.endpoints = endpoints
        self.timeout = timeout
        self.user_agent = user_agent

    def query(self, name: str, record_type: str) -> list[str]:
        rtype = record_type.upper()
        expected_code = DNS_RECORD_TYPE_CODES.get(rtype)
        last_error: Exception | None = None

        for endpoint in self.endpoints:
            params = urllib.parse.urlencode({"name": name, "type": rtype})
            url = f"{endpoint}?{params}"
            req = urllib.request.Request(
                url,
                headers={
                    "Accept": "application/dns-json",
                    "User-Agent": self.user_agent,
                },
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # nosec B310
                    payload = json.loads(resp.read().decode("utf-8"))
            except (
                urllib.error.URLError,
                TimeoutError,
                OSError,
                http.client.HTTPException,
                ValueError,  # includes json.JSONDecodeError and UnicodeDecodeError
            ) as exc:
                # Any transport or decoding failure moves on to the next resolver.
                last_error = exc
                continue

            if not isinstance(payload, dict):
                last_error = DnsLookupError(f"Unexpected DoH response format from {endpoint}.")
                continue

            status = payload.get("Status", 0)
            # Status 0 = NOERROR, Status 3 = NXDOMAIN (valid empty result for optional records like _dmarc)
            if status == 3:
                return []
            if status != 0:
                last_error = DnsLookupError(f"DNS resolver returned RCODE {status} for {name} ({rtype}).")
                continue

            answers = payload.get("Answer") or []
            results: list[str] = []
            for ans in answers:
                if not isinstance(ans, dict):
                    continue
                if expected_code is not None and ans.get("type") != expected_code:
                    continue
                data = ans.get("data")
                if not isinstance(data, str):
                    continue
                if rtype == "TXT":
                    results.append(unquote_txt_record(data))
                else:
                    results.append(data.strip())
            return results

        raise DnsLookupError(f"Failed to query {rtype} records for {name}: {last_error}")
