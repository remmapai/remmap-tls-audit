"""Stdio JSON-RPC 2.0 MCP server for remmap-tls-audit."""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .config_audit import audit_tls_config
from .live import check_live_endpoint
from .pqc import evaluate_cert_pqc, evaluate_config_pqc
from .rules import RULES
from .x509 import audit_certificate_chain, load_certificates_from_bytes

TOOLS = [
    {
        "name": "check_endpoint",
        "description": "Inspect a TLS endpoint (SSRF-safe by default): multi-protocol probing (SSLv3-TLS 1.3), weak cipher enumeration, NIST FIPS 203 PQC hybrid KEX, OCSP/SCT/ALPN, X.509 certificate, and pin verification.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Public hostname, host:port, or https:// URL"},
                "warn_days": {"type": "integer", "default": 30},
                "pin_sha256": {"type": "string", "description": "Optional expected leaf certificate SHA-256 hex fingerprint"},
                "spki_pin": {"type": "string", "description": "Optional expected base64 SPKI SHA-256 pin"},
                "mtls": {"type": "boolean", "default": False},
                "allow_private": {"type": "boolean", "default": False},
                "probe_protocols": {"type": "boolean", "default": True},
                "probe_ciphers": {"type": "boolean", "default": True},
                "probe_pqc": {"type": "boolean", "default": True},
            },
            "required": ["target"],
        },
    },
    {
        "name": "audit_cert",
        "description": "Audit a PEM-encoded X.509 certificate or fullchain bundle offline with PQC/CNSA 2.0 readiness scoring and zero network calls.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pem": {"type": "string", "description": "PEM certificate or chain text"},
                "warn_days": {"type": "integer", "default": 30},
                "mtls": {"type": "boolean", "default": False},
                "pin_sha256": {"type": "string"},
                "spki_pin": {"type": "string"},
                "pqc": {"type": "boolean", "default": False},
            },
            "required": ["pem"],
        },
    },
    {
        "name": "audit_tls_config",
        "description": "Audit a Nginx, Caddy, HAProxy, Apache httpd, or Envoy TLS configuration offline with PQC readiness scoring.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "config": {"type": "string", "description": "TLS server configuration text"},
                "format": {"type": "string", "enum": ["nginx", "caddy", "haproxy", "apache", "envoy"]},
                "pqc": {"type": "boolean", "default": False},
            },
            "required": ["config"],
        },
    },
    {
        "name": "list_rules",
        "description": "List all remmap-tls-audit rules (TLS001-TLS030).",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _handle_tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "list_rules":
        return {
            "rules": [
                {
                    "id": r.id,
                    "severity": r.severity,
                    "category": r.category,
                    "title": r.title,
                    "remediation": r.remediation,
                    "cwe": r.cwe,
                }
                for r in RULES.values()
            ]
        }
    if name == "check_endpoint":
        res = check_live_endpoint(
            str(args["target"]),
            warn_days=int(args.get("warn_days", 30)),
            require_mtls=bool(args.get("mtls", False)),
            expected_pin_sha256=args.get("pin_sha256"),
            expected_spki_pin=args.get("spki_pin"),
            allow_private=bool(args.get("allow_private", False)),
            probe_protocols=bool(args.get("probe_protocols", True)),
            probe_ciphers=bool(args.get("probe_ciphers", True)),
            probe_pqc=bool(args.get("probe_pqc", True)),
        )
        return res.to_dict()
    if name == "audit_cert":
        pem_text = str(args["pem"])
        certs = load_certificates_from_bytes(pem_text.encode("utf-8"))
        findings = audit_certificate_chain(
            certs,
            target="inline.pem",
            warn_days=int(args.get("warn_days", 30)),
            require_mtls=bool(args.get("mtls", False)),
            expected_pin_sha256=args.get("pin_sha256"),
            expected_spki_pin=args.get("spki_pin"),
        )
        pqc_summary = None
        if certs:
            pqc_summary, pqc_f = evaluate_cert_pqc(certs[0], "inline.pem")
            if bool(args.get("pqc", False)):
                findings.extend(pqc_f)
        return {
            "certificates": [c.to_dict() for c in certs],
            "pqc_readiness": pqc_summary,
            "findings": [f.to_dict() for f in findings],
        }
    if name == "audit_tls_config":
        cfg_text = str(args["config"])
        detected, findings = audit_tls_config(
            cfg_text,
            target="inline.conf",
            fmt=args.get("format"),
        )
        pqc_summary, pqc_f = evaluate_config_pqc(
            cfg_text,
            "inline.conf",
            has_deprecated_protocols=any(f.rule_id == "TLS014" for f in findings),
        )
        if bool(args.get("pqc", False)):
            findings.extend(pqc_f)
        return {
            "format": detected,
            "pqc_readiness": pqc_summary,
            "findings": [f.to_dict() for f in findings],
        }
    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "remmap-tls-audit", "version": __version__},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            out = _handle_tool_call(params.get("name", ""), params.get("arguments") or {})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": str(exc)}], "isError": True},
            }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_rpc_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0
