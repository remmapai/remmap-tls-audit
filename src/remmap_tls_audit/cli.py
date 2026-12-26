"""Command-line interface for remmap-tls-audit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .baseline import (
    build_baseline,
    diff_baseline,
    load_baseline,
    load_hosts_file,
    save_baseline,
)
from .config_audit import SUPPORTED_FORMATS, audit_tls_config, audit_tls_config_file
from .live import SSRFError, check_live_endpoint
from .mcp_server import serve_stdio
from .pqc import evaluate_cert_pqc, evaluate_config_pqc
from .report import format_csv, format_html, format_json, format_sarif, format_text
from .rules import RULES, Finding, severity_meets
from .x509 import audit_certificate_chain, load_certificates_from_bytes, load_certificates_from_path

CERT_EXTS = {".pem", ".crt", ".cer", ".der"}
CONFIG_EXTS = {".conf", ".cfg", ".caddy", ".caddyfile", ".yaml", ".yml", ".htaccess"}
REPORT_FORMATS = ("text", "json", "sarif", "html", "csv")


def _iter_files(paths: list[str], allowed_exts: set[str]) -> list[Path]:
    result: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and (child.suffix.lower() in allowed_exts or child.name.lower() == "caddyfile"):
                    result.append(child)
        elif p.is_file():
            result.append(p)
        else:
            raise FileNotFoundError(f"Path not found: {raw}")
    return result


def _aggregate_pqc(items: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not items:
        return None
    if len(items) == 1:
        return items[0]
    avg_score = round(sum(int(i.get("score", 0)) for i in items) / len(items))
    grade = "A" if avg_score >= 90 else ("B" if avg_score >= 75 else ("C" if avg_score >= 50 else ("D" if avg_score >= 25 else "F")))
    statuses: dict[str, int] = {}
    for i in items:
        st = str(i.get("status", "unknown"))
        statuses[st] = statuses.get(st, 0) + 1
    return {
        "score": avg_score,
        "grade": grade,
        "status": "mixed" if len(statuses) > 1 else next(iter(statuses)),
        "targets_evaluated": len(items),
        "status_counts": statuses,
    }


def _emit(
    findings: list[Finding],
    *,
    fmt: str,
    output: str | None,
    targets: int,
    meta: dict[str, Any] | None = None,
    pqc_readiness: dict[str, Any] | None = None,
    baseline_diff: dict[str, Any] | None = None,
) -> None:
    if fmt == "json":
        rendered = format_json(findings, meta=meta, pqc_readiness=pqc_readiness, baseline_diff=baseline_diff)
    elif fmt == "sarif":
        rendered = format_sarif(findings)
    elif fmt == "csv":
        rendered = format_csv(findings)
    elif fmt == "html":
        rendered = format_html(
            findings,
            targets=targets,
            meta=meta,
            pqc_readiness=pqc_readiness,
            baseline_diff=baseline_diff,
        )
    else:
        rendered = format_text(
            findings,
            targets=targets,
            meta=meta,
            pqc_readiness=pqc_readiness,
            baseline_diff=baseline_diff,
        )
    if output:
        Path(output).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


def _exit_code(findings: list[Finding], fail_on: str) -> int:
    if fail_on == "never":
        return 0
    return 1 if any(severity_meets(f.severity, fail_on) for f in findings) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap-tls-audit",
        description="Zero-dependency TLS, multi-protocol & PQC prober, X.509 certificate, PKI, mTLS, and server TLS config auditor.",
    )
    parser.add_argument("--version", action="version", version=f"remmap-tls-audit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # check
    p_check = sub.add_parser("check", help="Inspect one or more TLS endpoints live (SSRF-safe by default).")
    p_check.add_argument("targets", nargs="*", help="Public hostnames, host:port, or https:// URLs")
    p_check.add_argument("--hosts-file", help="Path to newline-delimited list of TLS targets")
    p_check.add_argument("--timeout", type=float, default=8.0, help="Connection timeout in seconds (default: 8.0)")
    p_check.add_argument("--warn-days", type=int, default=30, help="Warn if cert expires within N days (default: 30)")
    p_check.add_argument("--mtls", action="store_true", help="Require clientAuth EKU on leaf certificate")
    p_check.add_argument("--pin-sha256", help="Expected leaf certificate SHA-256 hex fingerprint")
    p_check.add_argument("--spki-pin", help="Expected base64 SPKI SHA-256 pin")
    p_check.add_argument("--allow-private", action="store_true", help="Opt in to scanning private/local IPs for internal testing")
    p_check.add_argument("--no-probe-protocols", action="store_true", help="Skip SSLv3-TLS 1.3 multi-protocol wire probing")
    p_check.add_argument("--no-probe-ciphers", action="store_true", help="Skip weak cipher-suite class enumeration")
    p_check.add_argument("--no-probe-pqc", action="store_true", help="Skip TLS 1.3 Post-Quantum hybrid KEX probing")
    p_check.add_argument("--baseline", help="Compare against a saved baseline JSON file (fail-on applies to new findings)")
    p_check.add_argument("--write-baseline", help="Write current scan snapshot to a baseline JSON file")
    p_check.add_argument("--format", choices=REPORT_FORMATS, default="text")
    p_check.add_argument("--output", help="Write report to file")
    p_check.add_argument("--fail-on", choices=("error", "warning", "info", "never"), default="error")

    # cert
    p_cert = sub.add_parser("cert", help="Audit PEM/DER X.509 certificates and chains offline.")
    p_cert.add_argument("paths", nargs="+", help="Certificate files, directories, or '-' for stdin")
    p_cert.add_argument("--warn-days", type=int, default=30, help="Warn if cert expires within N days (default: 30)")
    p_cert.add_argument("--mtls", action="store_true", help="Require clientAuth EKU on leaf certificate")
    p_cert.add_argument("--pin-sha256", help="Expected leaf certificate SHA-256 hex fingerprint")
    p_cert.add_argument("--spki-pin", help="Expected base64 SPKI SHA-256 pin")
    p_cert.add_argument("--pqc", action="store_true", help="Emit TLS026 PQC/CNSA 2.0 readiness findings for classical keys")
    p_cert.add_argument("--baseline", help="Compare against a saved baseline JSON file")
    p_cert.add_argument("--write-baseline", help="Write current scan snapshot to a baseline JSON file")
    p_cert.add_argument("--format", choices=REPORT_FORMATS, default="text")
    p_cert.add_argument("--output", help="Write report to file")
    p_cert.add_argument("--fail-on", choices=("error", "warning", "info", "never"), default="error")

    # config
    p_cfg = sub.add_parser("config", help="Audit Nginx, Caddy, HAProxy, Apache httpd, or Envoy TLS configs offline.")
    p_cfg.add_argument("paths", nargs="+", help="Config files, directories, or '-' for stdin")
    p_cfg.add_argument("--server-format", choices=SUPPORTED_FORMATS, help="Force server config syntax")
    p_cfg.add_argument("--pqc", action="store_true", help="Emit TLS027 PQC hybrid group findings for server TLS configs")
    p_cfg.add_argument("--baseline", help="Compare against a saved baseline JSON file")
    p_cfg.add_argument("--write-baseline", help="Write current scan snapshot to a baseline JSON file")
    p_cfg.add_argument("--format", choices=REPORT_FORMATS, default="text")
    p_cfg.add_argument("--output", help="Write report to file")
    p_cfg.add_argument("--fail-on", choices=("error", "warning", "info", "never"), default="error")

    # list-rules
    p_rules = sub.add_parser("list-rules", help="List all audit rules.")
    p_rules.add_argument("--format", choices=("text", "json"), default="text")

    # mcp-server
    sub.add_parser("mcp-server", help="Run stdio JSON-RPC 2.0 MCP server for AI agents.")
    return parser


def _apply_baseline(
    findings: list[Finding],
    *,
    baseline_path: str | None,
    write_baseline_path: str | None,
    endpoints: list[dict[str, Any]] | None = None,
) -> tuple[list[Finding], dict[str, Any] | None]:
    if write_baseline_path:
        snap = build_baseline(findings, endpoints=endpoints)
        save_baseline(write_baseline_path, snap)

    if baseline_path:
        base = load_baseline(baseline_path)
        diff = diff_baseline(base, findings, endpoints=endpoints)
        return diff.new_findings, diff.to_dict()

    return findings, None


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "mcp-server":
        return serve_stdio()

    if args.command == "list-rules":
        if args.format == "json":
            import json
            print(json.dumps([r.__dict__ for r in RULES.values()], indent=2))
        else:
            for r in RULES.values():
                print(f"{r.id}  {r.severity.upper():7s}  [{r.category}]  {r.title}")
        return 0

    findings: list[Finding] = []
    meta: dict[str, Any] = {}

    if args.command == "check":
        all_targets: list[str] = list(args.targets or [])
        if args.hosts_file:
            try:
                for h in load_hosts_file(args.hosts_file):
                    if h not in all_targets:
                        all_targets.append(h)
            except FileNotFoundError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
        if not all_targets:
            print("error: provide at least one target or --hosts-file", file=sys.stderr)
            return 2

        endpoints: list[dict[str, Any]] = []
        pqc_items: list[dict[str, Any]] = []
        for raw_target in all_targets:
            try:
                res = check_live_endpoint(
                    raw_target,
                    timeout=args.timeout,
                    warn_days=args.warn_days,
                    require_mtls=args.mtls,
                    expected_pin_sha256=args.pin_sha256,
                    expected_spki_pin=args.spki_pin,
                    allow_private=args.allow_private,
                    probe_protocols=not args.no_probe_protocols,
                    probe_ciphers=not args.no_probe_ciphers,
                    probe_pqc=not args.no_probe_pqc,
                )
                findings.extend(res.findings)
                if res.pqc_readiness:
                    pqc_items.append(res.pqc_readiness)
                ep_summary: dict[str, Any] = {
                    "target": f"{res.host}:{res.port}",
                    "tls_version": res.tls_version,
                    "cipher": res.cipher_name,
                    "verified": res.verified,
                    "sha256_fingerprint": res.cert.sha256_fingerprint if res.cert else None,
                    "spki_sha256_pin": res.cert.spki_sha256_pin if res.cert else None,
                }
                if res.probe:
                    ep_summary.update(
                        {
                            "protocols_supported": res.probe.protocols_supported,
                            "pqc_kex_status": res.probe.pqc_kex_status,
                            "pqc_negotiated_group": res.probe.pqc_negotiated_group,
                            "ocsp_stapled": res.probe.ocsp_stapled,
                            "sct_tls_extension": res.probe.sct_tls_extension,
                            "alpn_protocol": res.probe.alpn_protocol,
                        }
                    )
                endpoints.append(ep_summary)
            except (SSRFError, ValueError, ConnectionError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2

        try:
            eval_findings, diff_dict = _apply_baseline(
                findings,
                baseline_path=args.baseline,
                write_baseline_path=args.write_baseline,
                endpoints=endpoints,
            )
        except (FileNotFoundError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        meta = endpoints[0] if len(endpoints) == 1 else {"endpoints": endpoints}
        _emit(
            findings,
            fmt=args.format,
            output=args.output,
            targets=len(all_targets),
            meta=meta,
            pqc_readiness=_aggregate_pqc(pqc_items),
            baseline_diff=diff_dict,
        )
        return _exit_code(eval_findings, args.fail_on)

    if args.command == "cert":
        targets_count = 0
        certs_meta: list[dict[str, Any]] = []
        pqc_items = []
        if args.paths == ["-"]:
            raw = sys.stdin.buffer.read()
            certs = load_certificates_from_bytes(raw)
            findings.extend(
                audit_certificate_chain(
                    certs,
                    target="<stdin>",
                    warn_days=args.warn_days,
                    require_mtls=args.mtls,
                    expected_pin_sha256=args.pin_sha256,
                    expected_spki_pin=args.spki_pin,
                )
            )
            if certs:
                pqc_sum, pqc_f = evaluate_cert_pqc(certs[0], "<stdin>")
                pqc_items.append(pqc_sum)
                if args.pqc:
                    findings.extend(pqc_f)
            targets_count = 1
            certs_meta.extend(c.to_dict() for c in certs)
        else:
            try:
                files = _iter_files(args.paths, CERT_EXTS)
            except FileNotFoundError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            for fpath in files:
                certs = load_certificates_from_path(fpath)
                findings.extend(
                    audit_certificate_chain(
                        certs,
                        target=str(fpath),
                        warn_days=args.warn_days,
                        require_mtls=args.mtls,
                        expected_pin_sha256=args.pin_sha256,
                        expected_spki_pin=args.spki_pin,
                    )
                )
                if certs:
                    pqc_sum, pqc_f = evaluate_cert_pqc(certs[0], str(fpath))
                    pqc_items.append(pqc_sum)
                    if args.pqc:
                        findings.extend(pqc_f)
                targets_count += 1
                certs_meta.extend(c.to_dict() for c in certs)

        try:
            eval_findings, diff_dict = _apply_baseline(
                findings,
                baseline_path=args.baseline,
                write_baseline_path=args.write_baseline,
            )
        except (FileNotFoundError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        _emit(
            findings,
            fmt=args.format,
            output=args.output,
            targets=targets_count,
            meta={"certificates": len(certs_meta)},
            pqc_readiness=_aggregate_pqc(pqc_items),
            baseline_diff=diff_dict,
        )
        return _exit_code(eval_findings, args.fail_on)

    if args.command == "config":
        targets_count = 0
        pqc_items = []
        if args.paths == ["-"]:
            text = sys.stdin.read()
            _, fnds = audit_tls_config(text, target="<stdin>", fmt=args.server_format)
            findings.extend(fnds)
            pqc_sum, pqc_f = evaluate_config_pqc(
                text,
                "<stdin>",
                has_deprecated_protocols=any(f.rule_id == "TLS014" for f in fnds),
            )
            pqc_items.append(pqc_sum)
            if args.pqc:
                findings.extend(pqc_f)
            targets_count = 1
        else:
            try:
                files = _iter_files(args.paths, CONFIG_EXTS)
            except FileNotFoundError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            for fpath in files:
                text = fpath.read_text(encoding="utf-8", errors="replace")
                _, fnds = audit_tls_config_file(fpath, fmt=args.server_format)
                findings.extend(fnds)
                pqc_sum, pqc_f = evaluate_config_pqc(
                    text,
                    str(fpath),
                    has_deprecated_protocols=any(f.rule_id == "TLS014" for f in fnds),
                )
                pqc_items.append(pqc_sum)
                if args.pqc:
                    findings.extend(pqc_f)
                targets_count += 1

        try:
            eval_findings, diff_dict = _apply_baseline(
                findings,
                baseline_path=args.baseline,
                write_baseline_path=args.write_baseline,
            )
        except (FileNotFoundError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        _emit(
            findings,
            fmt=args.format,
            output=args.output,
            targets=targets_count,
            pqc_readiness=_aggregate_pqc(pqc_items),
            baseline_diff=diff_dict,
        )
        return _exit_code(eval_findings, args.fail_on)

    return 0
