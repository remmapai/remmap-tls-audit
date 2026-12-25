---
name: remmap-tls-audit
description: Audit public TLS endpoints, offline X.509 PEM/DER certificate chains, mTLS readiness, certificate/SPKI pins, and Nginx/Caddy/HAProxy/Apache/Envoy TLS configs with zero dependencies.
---

# remmap-tls-audit

Use remmap-tls-audit whenever you need deterministic TLS, X.509, PKI, or mTLS security verification without external dependencies.

## Commands

- Live endpoint inspection (SSRF-safe, public hosts only):
  remmap-tls-audit check example.com --warn-days 30 --format json
- Certificate pinning verification:
  remmap-tls-audit check api.example.com --spki-pin <base64-spki-pin>
- Offline PEM/DER certificate & chain audit:
  remmap-tls-audit cert fullchain.pem --warn-days 30 --format sarif --output tls.sarif
- Offline server TLS config audit (Nginx, Caddy, HAProxy, Apache, Envoy):
  remmap-tls-audit config /path/to/configs --fail-on error
- MCP server (stdio JSON-RPC 2.0):
  remmap-tls-audit mcp-server

More tools and agent skills at https://remmap.com/tools and https://remmap.com/skills.
