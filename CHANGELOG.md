# Changelog

All notable changes to `remmap-tls-audit` are documented in this file.

## [0.2.0] - 2026-12-26

### Added
- **Bounded multi-protocol wire probing** (`tls_probe.py`): actively probes SSLv3, TLS 1.0, TLS 1.1, TLS 1.2, and TLS 1.3 acceptance using pure-Python stdlib raw TLS ClientHello handshakes and ServerHello/Alert parsing, detecting legacy protocol acceptance independent of local OpenSSL defaults.
- **Weak cipher-suite class enumeration**: probes acceptance of NULL, EXPORT, anonymous, RC4, 3DES (`TLS015`), CBC-SHA1, and static non-PFS RSA (`TLS023`) cipher suites.
- **Post-Quantum Cryptography (PQC) live & offline checks (NIST FIPS 203/204/205 & CNSA 2.0)**:
  - Live TLS 1.3 hybrid key-exchange probing for `X25519MLKEM768` (`0x11ec`), `SecP256r1MLKEM768` (`0x11eb`), and legacy `X25519Kyber768Draft00` (`0x6399`), handling both ServerHello `key_share` and HelloRetryRequest `selected_group`.
  - New rules `TLS024` (HNDL classical-only KEX exposure), `TLS025` (draft-only Kyber768Draft00), `TLS026` (quantum-vulnerable certificate key/signature vs CNSA 2.0 / FIPS 204/205), and `TLS027` (server TLS config missing PQC hybrid groups).
  - NIST FIPS 204 (ML-DSA-44/65/87) and FIPS 205 (SLH-DSA) OID recognition in the pure-Python ASN.1 X.509 parser.
  - Structured `pqc_readiness` summary object in JSON, text, HTML, and MCP outputs.
- **TLS extension checks**: OCSP stapling (`status_request` `0x0005`, `TLS028`), Certificate Transparency SCT TLS extension (`0x0012`, `TLS029`), and ALPN (`0x0010`, `TLS030`).
- **Batch host lists & drift baselines** (`baseline.py`): `--hosts-file`, `--write-baseline`, and `--baseline` diffing for findings and endpoint protocol/PQC/certificate drift.
- **HTML & CSV report exporters**: `--format html` (self-contained, XSS-safe) and `--format csv` (RFC 4180).
- **Opt-in private IP scanning**: `--allow-private` flag for internal/lab testing while preserving strict SSRF blocking by default.

## [0.1.0] - 2026-12-23

### Added
- Initial release with 22 rules (`TLS001`–`TLS022`), pure-Python RFC 5280 ASN.1 DER X.509 parser, SSRF-safe live TLS inspection, Nginx/Caddy/HAProxy/Apache/Envoy config auditing, SARIF 2.1.0 output, and stdio MCP server.
