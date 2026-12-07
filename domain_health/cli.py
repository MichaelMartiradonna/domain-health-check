"""Command-line interface for domain-health-check."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .checks import run_domain_health_check
from .scorecard import render_html_scorecard


def _validate_output_path(path: Path, *, suffix_choices: tuple[str, ...], overwrite: bool) -> None:
    if path.suffix.lower() not in suffix_choices:
        allowed = ", ".join(suffix_choices)
        raise ValueError(f"Output path '{path}' must end with {allowed}.")
    if path.exists() and not overwrite:
        raise ValueError(f"Output file already exists: '{path}'. Pass --overwrite to replace it.")
    if not path.parent.exists():
        raise ValueError(f"Output directory does not exist: '{path.parent}'.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="domain-health-check",
        description=(
            "Read-only CLI checking public DNS (MX, SPF, DMARC, optional DKIM), "
            "TLS certificate expiry, HTTPS redirect, and HTTP security headers."
        ),
    )
    parser.add_argument("domain", help="Bare public domain name to check (e.g. example.com).")
    parser.add_argument(
        "--dkim-selector",
        default=None,
        help="Optional DKIM selector to query at <selector>._domainkey.<domain> (e.g. google, selector1).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional path to write the normalized JSON report (.json).",
    )
    parser.add_argument(
        "--report-html",
        type=Path,
        default=None,
        help="Optional path to write a 1-page plain-English HTML Executive Scorecard (.html).",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow overwriting existing --out or --report-html files.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="Per-request network timeout in seconds (default: 8.0).",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 on warnings as well as failures (default exits 1 only on failures).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        print("Error: --timeout must be greater than 0.", file=sys.stderr)
        return 2

    try:
        if args.out is not None:
            _validate_output_path(args.out, suffix_choices=(".json",), overwrite=args.overwrite)
        if args.report_html is not None:
            _validate_output_path(args.report_html, suffix_choices=(".html", ".htm"), overwrite=args.overwrite)

        report = run_domain_health_check(
            args.domain,
            dkim_selector=args.dkim_selector,
            timeout=args.timeout,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    json_text = json.dumps(report.to_dict(), indent=2) + "\n"
    if args.out is not None:
        args.out.write_text(json_text, encoding="utf-8")
    else:
        sys.stdout.write(json_text)

    if args.report_html is not None:
        html_doc = render_html_scorecard(report)
        args.report_html.write_text(html_doc, encoding="utf-8")

    if report.summary.failed > 0:
        return 1
    if args.strict and report.summary.warned > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
