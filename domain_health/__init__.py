"""Read-only public domain health check package."""

from .checks import normalize_domain, run_domain_health_check
from .models import CheckResult, DomainReport, ScoreSummary
from .scorecard import render_html_scorecard

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "CheckResult",
    "DomainReport",
    "ScoreSummary",
    "normalize_domain",
    "render_html_scorecard",
    "run_domain_health_check",
]
