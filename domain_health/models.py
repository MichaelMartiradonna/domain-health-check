"""Normalized data models for domain health checks."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

VALID_STATUSES = ("pass", "warn", "fail", "skipped")


@dataclass(frozen=True)
class CheckResult:
    """Normalized outcome for one read-only public check."""

    id: str
    category: str
    title: str
    status: str  # "pass" | "warn" | "fail" | "skipped"
    summary: str
    business_impact: str
    recommendation: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScoreSummary:
    """Aggregate pass/warn/fail counts and letter grade."""

    score: int
    grade: str
    overall_status: str  # "pass" | "warn" | "fail"
    passed: int
    warned: int
    failed: int
    skipped: int
    evaluated: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DomainReport:
    """Top-level normalized JSON report for a domain health scan."""

    schema_version: str
    domain: str
    scanned_at_utc: str
    scope: str
    dkim_selector: str | None
    summary: ScoreSummary
    checks: list[CheckResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "domain": self.domain,
            "scanned_at_utc": self.scanned_at_utc,
            "scope": self.scope,
            "dkim_selector": self.dkim_selector,
            "summary": self.summary.to_dict(),
            "checks": [check.to_dict() for check in self.checks],
        }
