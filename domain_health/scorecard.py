"""Self-contained 1-page plain-English HTML Executive Scorecard generator."""

from __future__ import annotations

import html
import json

from .models import CheckResult, DomainReport

_STATUS_META = {
    "pass": {"label": "PASS", "icon": "&#10003;", "css": "pass"},
    "warn": {"label": "WARN", "icon": "&#9888;", "css": "warn"},
    "fail": {"label": "FAIL", "icon": "&#10007;", "css": "fail"},
    "skipped": {"label": "SKIPPED", "icon": "&ndash;", "css": "skipped"},
}

_VERDICT_TEXT = {
    "pass": ("Healthy Public Posture", "All checked public email and web records passed."),
    "warn": (
        "Needs Attention (Quick Wins Available)",
        "Core records work, but one or more email or web security settings should be tightened.",
    ),
    "fail": (
        "Action Required (Deliverability or Security Gaps)",
        "One or more critical public email or HTTPS records failed and should be fixed promptly.",
    ),
}


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _format_evidence(check: CheckResult) -> str:
    if not check.evidence:
        return "&mdash;"
    parts: list[str] = []
    for key, val in check.evidence.items():
        if val is None or val == "" or val == []:
            continue
        if isinstance(val, (list, dict)):
            rendered = json.dumps(val, ensure_ascii=True)
        else:
            rendered = str(val)
        if len(rendered) > 140:
            rendered = rendered[:137] + "..."
        parts.append(f"<code>{_esc(key)}</code>: {_esc(rendered)}")
    return "<br />".join(parts) if parts else "&mdash;"


def render_html_scorecard(report: DomainReport) -> str:
    """Render a standalone, print-friendly 1-page HTML Executive Scorecard.

    Zero external CSS/JS/fonts; every dynamic value is strictly HTML-escaped.
    """
    summary = report.summary
    verdict_title, verdict_sub = _VERDICT_TEXT.get(
        summary.overall_status, ("Domain Health Summary", "")
    )
    verdict_css = _STATUS_META[summary.overall_status]["css"]
    verdict_icon = _STATUS_META[summary.overall_status]["icon"]

    priority_items = [c for c in report.checks if c.status in ("fail", "warn")]
    priority_items.sort(key=lambda c: 0 if c.status == "fail" else 1)

    if priority_items:
        actions_html = "\n".join(
            f"""<li>
              <span class="badge {_STATUS_META[item.status]['css']}">{_STATUS_META[item.status]['icon']} {_STATUS_META[item.status]['label']}</span>
              <strong>{_esc(item.title)}:</strong> {_esc(item.recommendation)}
            </li>"""
            for item in priority_items
        )
    else:
        actions_html = "<li>No urgent gaps found in the checked public records. Re-run after any DNS, email, or web host change.</li>"

    rows_html = []
    for check in report.checks:
        meta = _STATUS_META[check.status]
        rows_html.append(
            f"""<tr>
              <td><span class="badge {meta['css']}">{meta['icon']} {meta['label']}</span></td>
              <td>
                <div class="check-title">{_esc(check.title)}</div>
                <div class="check-cat">{_esc(check.category)}</div>
              </td>
              <td>
                <div>{_esc(check.summary)}</div>
                <div class="muted">{_esc(check.business_impact)}</div>
              </td>
              <td class="evidence">{_format_evidence(check)}</td>
            </tr>"""
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Domain Health Scorecard &mdash; {_esc(report.domain)}</title>
  <style>
    :root {{
      --bg: #f8fafc;
      --surface: #ffffff;
      --ink: #0f172a;
      --muted: #475569;
      --border: #e2e8f0;
      --pass-bg: #dcfce7;
      --pass-ink: #166534;
      --warn-bg: #fef3c7;
      --warn-ink: #92400e;
      --fail-bg: #fee2e2;
      --fail-ink: #991b1b;
      --skip-bg: #f1f5f9;
      --skip-ink: #475569;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 24px 16px;
      background: var(--bg);
      color: var(--ink);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      font-size: 14px;
      line-height: 1.45;
    }}
    .page {{
      max-width: 960px;
      margin: 0 auto;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 28px 32px;
    }}
    .header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 16px;
      flex-wrap: wrap;
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
      margin-bottom: 18px;
    }}
    .eyebrow {{
      text-transform: uppercase;
      letter-spacing: 0.06em;
      font-size: 11px;
      font-weight: 700;
      color: var(--muted);
      margin: 0 0 4px;
    }}
    h1 {{
      margin: 0;
      font-size: 24px;
      line-height: 1.2;
    }}
    .meta {{
      margin-top: 6px;
      color: var(--muted);
      font-size: 12px;
    }}
    .grade-box {{
      text-align: center;
      min-width: 112px;
      padding: 10px 14px;
      border-radius: 10px;
      border: 1px solid var(--border);
    }}
    .grade-letter {{
      font-size: 32px;
      font-weight: 800;
      line-height: 1;
    }}
    .grade-score {{
      font-size: 12px;
      font-weight: 600;
      margin-top: 4px;
    }}
    .banner {{
      padding: 12px 16px;
      border-radius: 8px;
      margin-bottom: 18px;
      border: 1px solid transparent;
    }}
    .banner strong {{ display: block; font-size: 15px; margin-bottom: 2px; }}
    .pass {{ background: var(--pass-bg); color: var(--pass-ink); border-color: #bbf7d0; }}
    .warn {{ background: var(--warn-bg); color: var(--warn-ink); border-color: #fde68a; }}
    .fail {{ background: var(--fail-bg); color: var(--fail-ink); border-color: #fecaca; }}
    .skipped {{ background: var(--skip-bg); color: var(--skip-ink); border-color: var(--border); }}
    .tiles {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 10px;
      margin-bottom: 20px;
    }}
    .tile {{
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
    }}
    .tile-num {{ font-size: 20px; font-weight: 700; }}
    .tile-label {{ font-size: 12px; color: var(--muted); }}
    h2 {{
      font-size: 15px;
      margin: 18px 0 8px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
    }}
    .actions {{
      margin: 0 0 18px;
      padding-left: 18px;
    }}
    .actions li {{ margin-bottom: 6px; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }}
    th, td {{
      text-align: left;
      vertical-align: top;
      padding: 9px 8px;
      border-bottom: 1px solid var(--border);
    }}
    th {{
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
      background: #f8fafc;
    }}
    .badge {{
      display: inline-block;
      padding: 2px 7px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      white-space: nowrap;
      border: 1px solid transparent;
    }}
    .check-title {{ font-weight: 600; }}
    .check-cat {{ font-size: 11px; color: var(--muted); }}
    .muted {{ color: var(--muted); font-size: 12px; margin-top: 2px; }}
    .evidence {{ font-size: 12px; word-break: break-word; max-width: 260px; }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11px;
      background: #f1f5f9;
      padding: 1px 4px;
      border-radius: 4px;
    }}
    .footer {{
      margin-top: 20px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
      font-size: 11px;
      color: var(--muted);
    }}
    @media (max-width: 680px) {{
      .page {{ padding: 18px 14px; }}
      .tiles {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    }}
    @media print {{
      body {{ background: #ffffff; padding: 0; font-size: 12px; }}
      .page {{ border: none; border-radius: 0; padding: 0; max-width: none; }}
    }}
  </style>
</head>
<body>
  <main class="page">
    <header class="header">
      <div>
        <p class="eyebrow">Public Domain &amp; Email Health Scorecard</p>
        <h1>{_esc(report.domain)}</h1>
        <div class="meta">
          Scanned (UTC): {_esc(report.scanned_at_utc)} &middot;
          Scope: Public DNS, TLS &amp; HTTP headers only &middot;
          DKIM Selector: {_esc(report.dkim_selector or "not supplied")}
        </div>
      </div>
      <div class="grade-box {verdict_css}" aria-label="Overall grade {_esc(summary.grade)}">
        <div class="grade-letter">{_esc(summary.grade)}</div>
        <div class="grade-score">{summary.score} / 100</div>
      </div>
    </header>

    <section class="banner {verdict_css}" role="status">
      <strong>{verdict_icon} {_esc(verdict_title)}</strong>
      <span>{_esc(verdict_sub)}</span>
    </section>

    <section class="tiles" aria-label="Check counts">
      <div class="tile"><div class="tile-num">{summary.passed}</div><div class="tile-label">Passed</div></div>
      <div class="tile"><div class="tile-num">{summary.warned}</div><div class="tile-label">Warnings</div></div>
      <div class="tile"><div class="tile-num">{summary.failed}</div><div class="tile-label">Failures</div></div>
      <div class="tile"><div class="tile-num">{summary.evaluated}</div><div class="tile-label">Checks Evaluated</div></div>
    </section>

    <h2>Priority Next Steps</h2>
    <ul class="actions">
      {actions_html}
    </ul>

    <h2>Detailed Public Checks</h2>
    <table>
      <thead>
        <tr>
          <th style="width: 90px;">Status</th>
          <th style="width: 185px;">Check</th>
          <th>Plain-English Finding &amp; Business Impact</th>
          <th style="width: 240px;">Public Evidence</th>
        </tr>
      </thead>
      <tbody>
        {"".join(rows_html)}
      </tbody>
    </table>

    <footer class="footer">
      <strong>Read-Only, Non-Intrusive Notice:</strong> This report reads publicly published DNS records (MX, SPF, DMARC, optional DKIM)
      and makes ordinary visitor connections to the domain on ports 80 and 443 to read its TLS certificate and HTTP/HTTPS response headers.
      No port scanning, vulnerability exploitation, or authenticated access was performed.
    </footer>
  </main>
</body>
</html>
"""
