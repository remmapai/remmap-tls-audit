"""Text, JSON, SARIF 2.1.0, CSV, and HTML report formatters."""

from __future__ import annotations

import csv
import html
import io
import json
from typing import Any

from . import __version__
from .rules import RULES, Finding

SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def summarize_findings(findings: list[Finding]) -> dict[str, int]:
    counts = {"total": len(findings), "error": 0, "warning": 0, "info": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    return counts


def format_text(
    findings: list[Finding],
    *,
    targets: int = 1,
    meta: dict[str, Any] | None = None,
    pqc_readiness: dict[str, Any] | None = None,
    baseline_diff: dict[str, Any] | None = None,
) -> str:
    counts = summarize_findings(findings)
    lines = [
        f"remmap-tls-audit {__version__}: targets={targets}, findings={counts['total']}, "
        f"error={counts['error']}, warning={counts['warning']}, info={counts['info']}"
    ]
    if meta:
        for k, v in meta.items():
            if v is not None and not isinstance(v, (dict, list)):
                lines.append(f"  {k}: {v}")
    if pqc_readiness:
        lines.append(
            f"  pqc_readiness: grade={pqc_readiness.get('grade', '?')} "
            f"score={pqc_readiness.get('score', 0)}/100 status={pqc_readiness.get('status', 'unknown')}"
        )
    if baseline_diff:
        lines.append(
            f"  baseline_diff: new={baseline_diff.get('new_count', 0)}, "
            f"resolved={baseline_diff.get('resolved_count', 0)}, "
            f"unchanged={baseline_diff.get('unchanged_count', 0)}, "
            f"endpoint_drift={baseline_diff.get('endpoint_drift_count', 0)}"
        )
    for f in findings:
        loc = f"{f.target}:{f.line}" if f.line is not None else f.target
        lines.append(f"{loc}: {f.severity.upper():7s} {f.rule_id} {f.message}")
    if not findings:
        lines.append("  No findings.")
    return "\n".join(lines)


def format_json(
    findings: list[Finding],
    *,
    meta: dict[str, Any] | None = None,
    pqc_readiness: dict[str, Any] | None = None,
    baseline_diff: dict[str, Any] | None = None,
) -> str:
    payload: dict[str, Any] = {
        "tool": "remmap-tls-audit",
        "version": __version__,
        "summary": summarize_findings(findings),
        "findings": [f.to_dict() for f in findings],
    }
    if pqc_readiness is not None:
        payload["pqc_readiness"] = pqc_readiness
    if baseline_diff is not None:
        payload["baseline_diff"] = baseline_diff
    if meta:
        payload["metadata"] = meta
    return json.dumps(payload, indent=2)


def format_sarif(findings: list[Finding]) -> str:
    rules_used = {f.rule_id for f in findings}
    sarif_rules = []
    for rid in sorted(rules_used):
        rule = RULES.get(rid)
        if not rule:
            continue
        sarif_rules.append(
            {
                "id": rule.id,
                "name": rule.title,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": rule.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(rule.severity, "warning")},
                "properties": {"category": rule.category, "cwe": rule.cwe},
            }
        )

    results = []
    for f in findings:
        region = {"startLine": f.line} if f.line is not None else {"startLine": 1}
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.target},
                            "region": region,
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "remmap-tls-audit",
                        "version": __version__,
                        "informationUri": "https://github.com/remmapai/remmap-tls-audit",
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def format_csv(findings: list[Finding]) -> str:
    """Format findings as RFC 4180 CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        ["target", "line", "severity", "rule_id", "category", "cwe", "title", "message", "remediation"]
    )
    for f in findings:
        rule = RULES.get(f.rule_id)
        writer.writerow(
            [
                f.target,
                "" if f.line is None else str(f.line),
                f.severity,
                f.rule_id,
                rule.category if rule else "",
                rule.cwe if rule else "",
                rule.title if rule else "",
                f.message,
                rule.remediation if rule else "",
            ]
        )
    return buf.getvalue().rstrip("\n")


def format_html(
    findings: list[Finding],
    *,
    targets: int = 1,
    meta: dict[str, Any] | None = None,
    pqc_readiness: dict[str, Any] | None = None,
    baseline_diff: dict[str, Any] | None = None,
) -> str:
    """Render a self-contained, XSS-safe HTML5 audit report."""
    counts = summarize_findings(findings)
    esc = html.escape

    rows: list[str] = []
    for f in findings:
        rule = RULES.get(f.rule_id)
        loc = f"{f.target}:{f.line}" if f.line is not None else f.target
        sev_cls = f"sev-{esc(f.severity)}"
        rows.append(
            "<tr>"
            f"<td><span class='badge {sev_cls}'>{esc(f.severity.upper())}</span></td>"
            f"<td><code>{esc(f.rule_id)}</code></td>"
            f"<td>{esc(loc)}</td>"
            f"<td>{esc(f.message)}</td>"
            f"<td>{esc(rule.remediation if rule else '')}</td>"
            "</tr>"
        )
    table_body = "\n".join(rows) if rows else "<tr><td colspan='5'>No findings.</td></tr>"

    pqc_block = ""
    if pqc_readiness:
        grade = esc(str(pqc_readiness.get("grade", "?")))
        score = esc(str(pqc_readiness.get("score", 0)))
        status = esc(str(pqc_readiness.get("status", "unknown")))
        pqc_block = (
            "<div class='card'>"
            "<div class='label'>PQC Readiness</div>"
            f"<div class='value'>{grade} ({score}/100)</div>"
            f"<div class='sub'>{status}</div>"
            "</div>"
        )

    drift_block = ""
    if baseline_diff:
        drift_block = (
            "<section class='panel'>"
            "<h2>Baseline Drift</h2>"
            f"<p>New: <strong>{int(baseline_diff.get('new_count', 0))}</strong> | "
            f"Resolved: <strong>{int(baseline_diff.get('resolved_count', 0))}</strong> | "
            f"Unchanged: <strong>{int(baseline_diff.get('unchanged_count', 0))}</strong> | "
            f"Endpoint Drift: <strong>{int(baseline_diff.get('endpoint_drift_count', 0))}</strong></p>"
            "</section>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>remmap-tls-audit {esc(__version__)} Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 2rem; color: #111827; background: #f9fafb; }}
  h1 {{ margin: 0 0 0.25rem 0; font-size: 1.5rem; }}
  .subtitle {{ color: #6b7280; margin-bottom: 1.5rem; }}
  .cards {{ display: flex; flex-wrap: wrap; gap: 1rem; margin-bottom: 1.5rem; }}
  .card {{ background: #ffffff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 1rem 1.25rem; min-width: 140px; }}
  .card .label {{ font-size: 0.75rem; text-transform: uppercase; color: #6b7280; letter-spacing: 0.05em; }}
  .card .value {{ font-size: 1.5rem; font-weight: 700; margin-top: 0.25rem; }}
  .card .sub {{ font-size: 0.8rem; color: #4b5563; margin-top: 0.15rem; }}
  .panel {{ background: #ffffff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1.5rem; }}
  table {{ width: 100%; border-collapse: collapse; background: #ffffff; border: 1px solid #e5e7eb; border-radius: 8px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 0.65rem 0.8rem; border-bottom: 1px solid #e5e7eb; vertical-align: top; font-size: 0.9rem; }}
  th {{ background: #f3f4f6; font-weight: 600; }}
  .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 9999px; font-size: 0.75rem; font-weight: 600; }}
  .sev-error {{ background: #fee2e2; color: #991b1b; }}
  .sev-warning {{ background: #fef3c7; color: #92400e; }}
  .sev-info {{ background: #dbeafe; color: #1e40af; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; }}
</style>
</head>
<body>
  <h1>remmap-tls-audit Report</h1>
  <div class="subtitle">Version {esc(__version__)} &middot; Targets scanned: {int(targets)}</div>
  <div class="cards">
    <div class="card"><div class="label">Total Findings</div><div class="value">{counts['total']}</div></div>
    <div class="card"><div class="label">Errors</div><div class="value">{counts['error']}</div></div>
    <div class="card"><div class="label">Warnings</div><div class="value">{counts['warning']}</div></div>
    <div class="card"><div class="label">Info</div><div class="value">{counts['info']}</div></div>
    {pqc_block}
  </div>
  {drift_block}
  <table>
    <thead>
      <tr><th>Severity</th><th>Rule</th><th>Target</th><th>Message</th><th>Remediation</th></tr>
    </thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
</body>
</html>"""
