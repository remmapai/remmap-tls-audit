"""Text, JSON, and SARIF 2.1.0 report formatters."""

from __future__ import annotations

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


def format_text(findings: list[Finding], *, targets: int = 1, meta: dict[str, Any] | None = None) -> str:
    counts = summarize_findings(findings)
    lines = [
        f"remmap-tls-audit {__version__}: targets={targets}, findings={counts['total']}, "
        f"error={counts['error']}, warning={counts['warning']}, info={counts['info']}"
    ]
    if meta:
        for k, v in meta.items():
            if v is not None:
                lines.append(f"  {k}: {v}")
    for f in findings:
        loc = f"{f.target}:{f.line}" if f.line is not None else f.target
        lines.append(f"{loc}: {f.severity.upper():7s} {f.rule_id} {f.message}")
    if not findings:
        lines.append("  No findings.")
    return "\n".join(lines)


def format_json(findings: list[Finding], *, meta: dict[str, Any] | None = None) -> str:
    payload: dict[str, Any] = {
        "tool": "remmap-tls-audit",
        "version": __version__,
        "summary": summarize_findings(findings),
        "findings": [f.to_dict() for f in findings],
    }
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
