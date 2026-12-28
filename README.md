> **Consolidated into flagship RemMap (`v0.11.0+`)**
>
> All rules (`TLS001-TLS030`) and detection logic from `remmap-tls-audit` now live in the unified flagship CLI: **[remmapai/remmap](https://github.com/remmapai/remmap)** (`network` module).
>
> Install & run:
> ```bash
> pip install remmap
> remmap tls <target> [--live]
> ```
> This standalone repository is archived for historical reference.

# remmap-tls-audit

[![CI](https://github.com/remmapai/remmap-tls-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/remmapai/remmap-tls-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Ftools-0b7285.svg)](https://remmap.com/tools)

**Zero-dependency TLS, multi-protocol & Post-Quantum Cryptography (PQC) prober, X.509 certificate chain, PKI, mTLS, and server TLS configuration auditor — as a Python CLI, GitHub Action, and stdio MCP server.**

`remmap-tls-audit` inspects live TLS endpoints (with bounded raw TLS wire probing for SSLv3–TLS 1.3, weak cipher classes, NIST FIPS 203 PQC hybrid key exchange, OCSP stapling, CT SCTs, and ALPN), offline PEM/DER X.509 certificates and chains (pure-Python RFC 5280 ASN.1 DER parser with NIST FIPS 204/205 OID support), and Nginx, Caddy, HAProxy, Apache httpd, and Envoy TLS configurations. It reports structured findings (`TLS001`–`TLS030`) and `pqc_readiness` scoring in text, JSON, SARIF 2.1.0, HTML, or CSV.

- **`check [host[:port]...] [--hosts-file <path>]`**: SSRF-safe live TLS inspection (refuses loopback, RFC 1918, link-local, CGNAT `100.64.0.0/10`, and `.local`/`.internal`/`.ts.net` unless `--allow-private` is explicitly passed).
  - **Bounded multi-protocol probing**: actively probes SSLv3, TLS 1.0, TLS 1.1, TLS 1.2, and TLS 1.3 acceptance via raw TLS ClientHello handshakes even when local OpenSSL defaults disable legacy protocols.
  - **Cipher-suite enumeration**: probes weak cipher classes (NULL, EXPORT, anonymous, RC4, 3DES, CBC-SHA1, static non-PFS RSA) per endpoint.
  - **Post-Quantum Cryptography (PQC) probing (NIST FIPS 203/204/205 & CNSA 2.0)**: probes TLS 1.3 hybrid key exchange (`X25519MLKEM768` `0x11ec`, `SecP256r1MLKEM768` `0x11eb`, legacy `X25519Kyber768Draft00` `0x6399`), handling both ServerHello `key_share` and HelloRetryRequest `selected_group`, and emits Harvest-Now-Decrypt-Later (HNDL) findings plus a `pqc_readiness` score object.
  - **TLS extensions**: checks OCSP stapling (`status_request` `0x0005`), Certificate Transparency SCTs (`0x0012`), and ALPN (`0x0010`).
  - **Batch & drift baselines**: scan host lists via `--hosts-file` and track regressions via `--write-baseline` / `--baseline`.
- **`cert <path>...`**: Offline PEM/DER certificate and fullchain bundle auditor. Checks expiry, CA/B Forum 398-day lifetime cap, weak signatures (MD5/SHA-1), weak keys (RSA < 2048, DSA, weak EC), missing or overbroad SANs, self-signed leaf, CA:TRUE on leaf, Extended Key Usage (`serverAuth` / `--mtls` `clientAuth`), embedded CT SCTs, chain linkage, and PQC/CNSA 2.0 readiness (`--pqc`, NIST FIPS 204 ML-DSA & FIPS 205 SLH-DSA OID recognition).
- **`config <path>...`**: Offline server TLS config auditor for Nginx, Caddy, HAProxy, Apache httpd, and Envoy. Catches deprecated protocols (SSLv3/TLS 1.0/TLS 1.1), weak ciphers (RC4/3DES/DES/NULL/EXPORT/MD5), missing or short HSTS, disabled upstream TLS verification, insecure mTLS (`optional_no_ca`), TLS compression, and PQC hybrid group readiness (`--pqc`).
- **`list-rules`**: Prints the full 30-rule catalog (`TLS001`–`TLS030`).
- **`mcp-server`**: Stdio JSON-RPC 2.0 MCP server exposing `check_endpoint`, `audit_cert`, `audit_tls_config`, and `list_rules` for AI agents.

Uses only the Python 3.10+ standard library and sends zero telemetry.

**More from RemMap:** [RemMap tools](https://remmap.com/tools) · [Agent skills](https://remmap.com/skills) · [remmap.com](https://remmap.com)

## Install

    pip install remmap-tls-audit

Or from source:

    pip install git+https://github.com/remmapai/remmap-tls-audit@v0.2.0

## Quickstart

    # Inspect a public TLS endpoint live (multi-protocol, weak ciphers, PQC hybrid KEX, OCSP/SCT/ALPN)
    remmap-tls-audit check remmap.com --warn-days 30 --format json

    # Batch-scan a host list, save a baseline, and export a self-contained HTML report
    remmap-tls-audit check --hosts-file hosts.txt --write-baseline tls-baseline.json --format html --output report.html

    # Run CI drift checks against a saved baseline (exits non-zero only on new findings)
    remmap-tls-audit check --hosts-file hosts.txt --baseline tls-baseline.json --fail-on warning

    # Verify an endpoint against an expected SPKI pin
    remmap-tls-audit check api.example.com --spki-pin <base64-spki-pin>

    # Audit a PEM certificate chain offline with PQC/CNSA 2.0 checks and emit SARIF or CSV
    remmap-tls-audit cert fullchain.pem --pqc --format sarif --output tls.sarif
    remmap-tls-audit cert fullchain.pem --pqc --format csv --output tls.csv

    # Audit Nginx, Caddy, HAProxy, Apache, or Envoy TLS configs in CI
    remmap-tls-audit config examples/nginx-vulnerable.conf --pqc --fail-on error

    # List all 30 rules
    remmap-tls-audit list-rules

## GitHub Action

    - uses: remmapai/remmap-tls-audit@v0.2.0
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
