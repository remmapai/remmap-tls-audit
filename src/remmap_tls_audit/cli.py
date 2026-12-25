"""Command-line interface for remmap-tls-audit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .config_audit import SUPPORTED_FORMATS, audit_tls_config, audit_tls_config_file
from .live import SSRFError, check_live_endpoint
from .mcp_server import serve_stdio
from .report import format_json, format_sarif, format_text
from .rules import RULES, Finding, severity_meets
from .x509 import audit_certificate_chain, load_certificates_from_bytes, load_certificates_from_path

CERT_EXTS = {".pem", ".crt", ".cer", ".der"}
CONFIG_EXTS = {".conf", ".cfg", ".caddy", ".caddyfile", ".yaml", ".yml", ".htaccess"}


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


def _emit(findings: list[Finding], *, fmt: str, output: str | None, targets: int, meta: dict[str, Any] | None = None) -> None:
    if fmt == "json":
        rendered = format_json(findings, meta=meta)
    elif fmt == "sarif":
        rendered = format_sarif(findings)
    else:
        rendered = format_text(findings, targets=targets, meta=meta)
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
        description="Zero-dependency TLS, X.509 certificate, PKI, mTLS, and server TLS config auditor.",
    )
    parser.add_argument("--version", action="version", version=f"remmap-tls-audit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # check
    p_check = sub.add_parser("check", help="Inspect one or more public TLS endpoints live (SSRF-safe).")
    p_check.add_argument("targets", nargs="+", help="Public hostnames, host:port, or https:// URLs")
    p_check.add_argument("--timeout", type=float, default=8.0, help="Connection timeout in seconds (default: 8.0)")
    p_check.add_argument("--warn-days", type=int, default=30, help="Warn if cert expires within N days (default: 30)")
    p_check.add_argument("--mtls", action="store_true", help="Require clientAuth EKU on leaf certificate")
    p_check.add_argument("--pin-sha256", help="Expected leaf certificate SHA-256 hex fingerprint")
    p_check.add_argument("--spki-pin", help="Expected base64 SPKI SHA-256 pin")
    p_check.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p_check.add_argument("--output", help="Write report to file")
    p_check.add_argument("--fail-on", choices=("error", "warning", "info", "never"), default="error")

    # cert
    p_cert = sub.add_parser("cert", help="Audit PEM/DER X.509 certificates and chains offline.")
    p_cert.add_argument("paths", nargs="+", help="Certificate files, directories, or '-' for stdin")
    p_cert.add_argument("--warn-days", type=int, default=30, help="Warn if cert expires within N days (default: 30)")
    p_cert.add_argument("--mtls", action="store_true", help="Require clientAuth EKU on leaf certificate")
    p_cert.add_argument("--pin-sha256", help="Expected leaf certificate SHA-256 hex fingerprint")
    p_cert.add_argument("--spki-pin", help="Expected base64 SPKI SHA-256 pin")
    p_cert.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p_cert.add_argument("--output", help="Write report to file")
    p_cert.add_argument("--fail-on", choices=("error", "warning", "info", "never"), default="error")

    # config
    p_cfg = sub.add_parser("config", help="Audit Nginx, Caddy, HAProxy, Apache httpd, or Envoy TLS configs offline.")
    p_cfg.add_argument("paths", nargs="+", help="Config files, directories, or '-' for stdin")
    p_cfg.add_argument("--server-format", choices=SUPPORTED_FORMATS, help="Force server config syntax")
    p_cfg.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p_cfg.add_argument("--output", help="Write report to file")
    p_cfg.add_argument("--fail-on", choices=("error", "warning", "info", "never"), default="error")

    # list-rules
    p_rules = sub.add_parser("list-rules", help="List all audit rules.")
    p_rules.add_argument("--format", choices=("text", "json"), default="text")

    # mcp-server
    sub.add_parser("mcp-server", help="Run stdio JSON-RPC 2.0 MCP server for AI agents.")
    return parser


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
        endpoints: list[dict[str, Any]] = []
        for raw_target in args.targets:
            try:
                res = check_live_endpoint(
                    raw_target,
                    timeout=args.timeout,
                    warn_days=args.warn_days,
                    require_mtls=args.mtls,
                    expected_pin_sha256=args.pin_sha256,
                    expected_spki_pin=args.spki_pin,
                )
                findings.extend(res.findings)
                endpoints.append(
                    {
                        "target": f"{res.host}:{res.port}",
                        "tls_version": res.tls_version,
                        "cipher": res.cipher_name,
                        "verified": res.verified,
                        "sha256_fingerprint": res.cert.sha256_fingerprint if res.cert else None,
                        "spki_sha256_pin": res.cert.spki_sha256_pin if res.cert else None,
                    }
                )
            except (SSRFError, ValueError, ConnectionError) as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
        if len(endpoints) == 1:
            meta = endpoints[0]
        else:
            meta = {"endpoints": endpoints}
        _emit(findings, fmt=args.format, output=args.output, targets=len(args.targets), meta=meta)
        return _exit_code(findings, args.fail_on)

    if args.command == "cert":
        targets_count = 0
        certs_meta: list[dict[str, Any]] = []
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
                targets_count += 1
                certs_meta.extend(c.to_dict() for c in certs)
        _emit(findings, fmt=args.format, output=args.output, targets=targets_count, meta={"certificates": len(certs_meta)})
        return _exit_code(findings, args.fail_on)

    if args.command == "config":
        targets_count = 0
        if args.paths == ["-"]:
            text = sys.stdin.read()
            _, fnds = audit_tls_config(text, target="<stdin>", fmt=args.server_format)
            findings.extend(fnds)
            targets_count = 1
        else:
            try:
                files = _iter_files(args.paths, CONFIG_EXTS)
            except FileNotFoundError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            for fpath in files:
                _, fnds = audit_tls_config_file(fpath, fmt=args.server_format)
                findings.extend(fnds)
                targets_count += 1
        _emit(findings, fmt=args.format, output=args.output, targets=targets_count)
        return _exit_code(findings, args.fail_on)

    return 0
