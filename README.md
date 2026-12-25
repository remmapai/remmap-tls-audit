# remmap-tls-audit

[![CI](https://github.com/remmapai/remmap-tls-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/remmapai/remmap-tls-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Ftools-0b7285.svg)](https://remmap.com/tools)

**Zero-dependency TLS, X.509 certificate chain, PKI, mTLS, and server TLS configuration auditor — as a Python CLI, GitHub Action, and stdio MCP server.**

remmap-tls-audit inspects live public TLS endpoints, offline PEM/DER X.509 certificates and chains (using a pure-Python RFC 5280 ASN.1 DER parser with zero third-party dependencies), and Nginx, Caddy, HAProxy, Apache httpd, and Envoy TLS configurations. It reports structured findings (TLS001–TLS022) in text, JSON, or SARIF 2.1.0 for GitHub Code Scanning.

- **check &lt;host[:port]&gt;**: SSRF-safe live TLS handshake inspection (refuses loopback, RFC 1918, link-local, Tailscale 100.64.0.0/10, and .local/.internal/.ts.net targets). Verifies trust chain, protocol version, cipher suite, X.509 metadata, expiry, and optional SHA-256 certificate fingerprint or SPKI pin (--pin-sha256 / --spki-pin).
- **cert &lt;path&gt;...**: Offline PEM/DER certificate and fullchain bundle auditor. Checks expiry, CA/B Forum 398-day lifetime cap, weak signatures (MD5/SHA-1), weak keys (RSA < 2048, DSA, weak EC), missing or overbroad SANs, self-signed leaf, CA:TRUE on leaf, Extended Key Usage (serverAuth / --mtls clientAuth), embedded CT SCTs, and chain issuer-subject linkage.
- **config &lt;path&gt;...**: Offline server TLS config auditor for Nginx, Caddy, HAProxy, Apache httpd, and Envoy. Catches deprecated protocols (SSLv3/TLS 1.0/TLS 1.1), weak ciphers (RC4/3DES/DES/NULL/EXPORT/MD5), missing or short HSTS, disabled upstream TLS verification (proxy_ssl_verify off, tls_insecure_skip_verify, verify none), insecure mTLS (optional_no_ca), and TLS compression (SSLCompression on).
- **list-rules**: Prints the full rule catalog (TLS001–TLS022).
- **mcp-server**: Stdio JSON-RPC 2.0 MCP server exposing check_endpoint, audit_cert, audit_tls_config, and list_rules for AI agents.

Uses only the Python 3.10+ standard library and sends zero telemetry.

**More from RemMap:** [RemMap tools](https://remmap.com/tools) · [Agent skills](https://remmap.com/skills) · [remmap.com](https://remmap.com)

## Install

    pip install remmap-tls-audit

Or from source:

    pip install git+https://github.com/remmapai/remmap-tls-audit@v0.1.0

## Quickstart

    # Inspect a public TLS endpoint live
    remmap-tls-audit check remmap.com --warn-days 30

    # Verify an endpoint against an expected SPKI pin
    remmap-tls-audit check api.example.com --spki-pin <base64-spki-pin>

    # Audit a PEM certificate chain offline and emit SARIF
    remmap-tls-audit cert fullchain.pem --format sarif --output tls.sarif

    # Audit Nginx, Caddy, HAProxy, Apache, or Envoy TLS configs in CI
    remmap-tls-audit config examples/nginx-vulnerable.conf --fail-on error

    # List all 22 rules
    remmap-tls-audit list-rules

## GitHub Action

    - uses: remmapai/remmap-tls-audit@v0.1.0
      with:
        mode: config
        target: deploy/nginx/
        fail-on: error
        sarif-file: tls-audit.sarif

## MCP Server (AI Agents)

    {
      "mcpServers": {
        "remmap-tls-audit": {
          "command": "remmap-tls-audit",
          "args": ["mcp-server"]
        }
      }
    }

## Links

- RemMap: https://remmap.com
- Tools: https://remmap.com/tools
- Agent skills: https://remmap.com/skills
- License: MIT
