"""Batch host list loader and drift baseline snapshotting/comparison."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __version__
from .rules import Finding


def load_hosts_file(path: str | Path) -> list[str]:
    """Load newline-delimited TLS targets from a file, ignoring blank lines and '#' comments."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Hosts file not found: {path}")
    hosts: list[str] = []
    for raw_line in p.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if line and line not in hosts:
            hosts.append(line)
    return hosts


def _finding_key(f: Finding) -> tuple[str, str, str, int | None]:
    return (f.target, f.rule_id, f.severity, f.line)


def _dict_finding_key(d: dict[str, Any]) -> tuple[str, str, str, int | None]:
    return (
        str(d.get("target", "")),
        str(d.get("rule_id", "")),
        str(d.get("severity", "")),
        d.get("line"),
    )


def build_baseline(
    findings: list[Finding],
    *,
    endpoints: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Create a deterministic JSON-serializable baseline snapshot."""
    finding_entries = []
    seen: set[tuple[str, str, str, int | None]] = set()
    for f in findings:
        k = _finding_key(f)
        if k in seen:
            continue
        seen.add(k)
        entry: dict[str, Any] = {
            "target": f.target,
            "rule_id": f.rule_id,
            "severity": f.severity,
            "message": f.message,
        }
        if f.line is not None:
            entry["line"] = f.line
        finding_entries.append(entry)

    finding_entries.sort(key=lambda x: (x["target"], x["rule_id"], x.get("line") or 0))

    ep_map: dict[str, dict[str, Any]] = {}
    for ep in endpoints or []:
        t = str(ep.get("target", ""))
        if not t:
            continue
        ep_map[t] = {
            "protocols_supported": sorted(ep.get("protocols_supported") or []),
            "pqc_kex_status": ep.get("pqc_kex_status"),
            "sha256_fingerprint": ep.get("sha256_fingerprint"),
            "ocsp_stapled": ep.get("ocsp_stapled"),
            "alpn_protocol": ep.get("alpn_protocol"),
        }

    return {
        "schema_version": 1,
        "tool": "remmap-tls-audit",
        "version": __version__,
        "findings": finding_entries,
        "endpoints": ep_map,
    }


def save_baseline(path: str | Path, baseline: dict[str, Any]) -> None:
    Path(path).write_text(json.dumps(baseline, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_baseline(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Baseline file not found: {path}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "findings" not in data:
        raise ValueError(f"Invalid baseline file format: {path}")
    return data


@dataclass
class BaselineDiff:
    new_findings: list[Finding] = field(default_factory=list)
    unchanged_findings: list[Finding] = field(default_factory=list)
    resolved_findings: list[dict[str, Any]] = field(default_factory=list)
    endpoint_drift: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "new_count": len(self.new_findings),
            "resolved_count": len(self.resolved_findings),
            "unchanged_count": len(self.unchanged_findings),
            "endpoint_drift_count": len(self.endpoint_drift),
            "new_findings": [f.to_dict() for f in self.new_findings],
            "resolved_findings": self.resolved_findings,
            "endpoint_drift": self.endpoint_drift,
        }


def diff_baseline(
    baseline: dict[str, Any],
    findings: list[Finding],
    *,
    endpoints: list[dict[str, Any]] | None = None,
) -> BaselineDiff:
    """Compare current findings & endpoint posture against a saved baseline."""
    base_map: dict[tuple[str, str, str, int | None], dict[str, Any]] = {}
    for item in baseline.get("findings") or []:
        base_map[_dict_finding_key(item)] = item

    cur_keys: set[tuple[str, str, str, int | None]] = set()
    new_findings: list[Finding] = []
    unchanged_findings: list[Finding] = []

    for f in findings:
        k = _finding_key(f)
        cur_keys.add(k)
        if k in base_map:
            unchanged_findings.append(f)
        else:
            new_findings.append(f)

    resolved_findings = [item for k, item in base_map.items() if k not in cur_keys]

    drift: list[dict[str, Any]] = []
    base_eps: dict[str, dict[str, Any]] = baseline.get("endpoints") or {}
    for ep in endpoints or []:
        target = str(ep.get("target", ""))
        if not target or target not in base_eps:
            continue
        prev = base_eps[target]
        changes: dict[str, dict[str, Any]] = {}
        cur_norm = {
            "protocols_supported": sorted(ep.get("protocols_supported") or []),
            "pqc_kex_status": ep.get("pqc_kex_status"),
            "sha256_fingerprint": ep.get("sha256_fingerprint"),
            "ocsp_stapled": ep.get("ocsp_stapled"),
            "alpn_protocol": ep.get("alpn_protocol"),
        }
        for field_name, cur_val in cur_norm.items():
            prev_val = prev.get(field_name)
            if prev_val != cur_val:
                changes[field_name] = {"before": prev_val, "after": cur_val}
        if changes:
            drift.append({"target": target, "changes": changes})

    return BaselineDiff(
        new_findings=new_findings,
        unchanged_findings=unchanged_findings,
        resolved_findings=resolved_findings,
        endpoint_drift=drift,
    )
