"""Rule catalog and finding model for remmap-tls-audit."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str  # "error" | "warning" | "info"
    category: str
    title: str
    description: str
    remediation: str
    cwe: str = ""


@dataclass
class Finding:
    rule_id: str
    severity: str
    message: str
    target: str
    line: int | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "target": self.target,
        }
        if self.line is not None:
            out["line"] = self.line
        if self.evidence:
            out["evidence"] = self.evidence
        return out


RULES: dict[str, Rule] = {
    "TLS001": Rule(
        id="TLS001",
        severity="error",
        category="certificate-validity",
        title="Certificate has expired",
        description="The X.509 certificate notAfter timestamp is in the past.",
        remediation="Renew and deploy a valid certificate immediately.",
        cwe="CWE-298",
    ),
    "TLS002": Rule(
        id="TLS002",
        severity="warning",
        category="certificate-validity",
        title="Certificate is expiring soon",
        description="The X.509 certificate expires within the configured warning threshold.",
        remediation="Renew the certificate before expiry and enable automated renewal (ACME).",
        cwe="CWE-298",
    ),
    "TLS003": Rule(
        id="TLS003",
        severity="error",
        category="certificate-validity",
        title="Certificate is not yet valid",
        description="The X.509 certificate notBefore timestamp is in the future.",
        remediation="Verify system clocks and deploy a certificate valid for the current time.",
        cwe="CWE-298",
    ),
    "TLS004": Rule(
        id="TLS004",
        severity="warning",
        category="certificate-validity",
        title="Certificate lifetime exceeds 398 days",
        description="Leaf certificate validity exceeds the 398-day CA/Browser Forum baseline maximum.",
        remediation="Issue shorter-lived leaf certificates (90 days or fewer recommended).",
        cwe="CWE-298",
    ),
    "TLS005": Rule(
        id="TLS005",
        severity="error",
        category="cryptography",
        title="Weak certificate signature algorithm",
        description="Certificate is signed using a deprecated hash algorithm (MD2, MD5, or SHA-1).",
        remediation="Re-issue the certificate signed with SHA-256, SHA-384, SHA-512, Ed25519, or ML-DSA.",
        cwe="CWE-328",
    ),
    "TLS006": Rule(
        id="TLS006",
        severity="error",
        category="cryptography",
        title="Weak public key algorithm or size",
        description="Certificate uses RSA < 2048 bits, DSA, or an elliptic curve smaller than 224 bits.",
        remediation="Generate a new key pair using RSA >= 2048 bits, ECDSA P-256/P-384, Ed25519, or ML-DSA.",
        cwe="CWE-326",
    ),
    "TLS007": Rule(
        id="TLS007",
        severity="error",
        category="certificate-identity",
        title="Missing Subject Alternative Name (SAN) extension",
        description="Leaf certificate has no Subject Alternative Name extension; modern TLS clients reject CN-only certs.",
        remediation="Re-issue the leaf certificate with explicit DNS or IP entries in subjectAltName.",
        cwe="CWE-297",
    ),
    "TLS008": Rule(
        id="TLS008",
        severity="warning",
        category="certificate-identity",
        title="Overbroad or malformed wildcard SAN",
        description="Certificate contains a bare or overly broad wildcard SAN entry.",
        remediation="Scope SAN entries to specific hostnames or single-label subdomains.",
        cwe="CWE-297",
    ),
    "TLS009": Rule(
        id="TLS009",
        severity="warning",
        category="certificate-trust",
        title="Self-signed leaf certificate",
        description="Leaf certificate issuer equals its subject, indicating a self-signed certificate.",
        remediation="Use a certificate issued by a trusted CA or internal PKI root.",
        cwe="CWE-295",
    ),
    "TLS010": Rule(
        id="TLS010",
        severity="error",
        category="certificate-trust",
        title="Leaf certificate has CA:TRUE basic constraint",
        description="The leaf certificate sets basicConstraints cA=TRUE, violating X.509 end-entity separation.",
        remediation="Re-issue the end-entity certificate with basicConstraints CA:FALSE.",
        cwe="CWE-295",
    ),
    "TLS011": Rule(
        id="TLS011",
        severity="warning",
        category="certificate-usage",
        title="Missing expected Extended Key Usage (EKU)",
        description="Leaf certificate EKU does not include serverAuth (or clientAuth when --mtls is required).",
        remediation="Include id-kp-serverAuth (and id-kp-clientAuth for mTLS) in extendedKeyUsage.",
        cwe="CWE-295",
    ),
    "TLS012": Rule(
        id="TLS012",
        severity="info",
        category="certificate-transparency",
        title="No embedded Certificate Transparency SCTs",
        description="Leaf certificate does not carry an embedded Signed Certificate Timestamp (SCT) extension.",
        remediation="Obtain certificates with embedded CT SCTs or deliver SCTs via TLS extension / OCSP stapling.",
        cwe="CWE-295",
    ),
    "TLS013": Rule(
        id="TLS013",
        severity="error",
        category="certificate-chain",
        title="Certificate chain ordering or linkage error",
        description="Adjacent certificates in the PEM bundle do not chain (issuer != next subject) or leaf is misplaced.",
        remediation="Order the bundle leaf-first followed by each issuing intermediate certificate.",
        cwe="CWE-295",
    ),
    "TLS014": Rule(
        id="TLS014",
        severity="error",
        category="protocol",
        title="Deprecated TLS/SSL protocol version",
        description="SSLv2, SSLv3, TLS 1.0, or TLS 1.1 is accepted by the endpoint or enabled in server configuration.",
        remediation="Restrict protocol support to TLS 1.2 and TLS 1.3 only.",
        cwe="CWE-327",
    ),
    "TLS015": Rule(
        id="TLS015",
        severity="error",
        category="cryptography",
        title="Weak or broken TLS cipher suite",
        description="A cipher using RC4, 3DES, DES, NULL, EXPORT, MD5, or anonymous key exchange is accepted or enabled.",
        remediation="Configure modern AEAD ciphers (ECDHE with AES-GCM or ChaCha20-Poly1305).",
        cwe="CWE-327",
    ),
    "TLS016": Rule(
        id="TLS016",
        severity="error",
        category="certificate-trust",
        title="TLS certificate verification or hostname mismatch failed",
        description="The live TLS endpoint failed standard CA trust or hostname verification.",
        remediation="Deploy a valid certificate chain matching the requested hostname.",
        cwe="CWE-295",
    ),
    "TLS017": Rule(
        id="TLS017",
        severity="error",
        category="certificate-pinning",
        title="Certificate fingerprint or SPKI pin mismatch",
        description="The endpoint or certificate SHA-256 fingerprint or SPKI pin does not match the expected value.",
        remediation="Verify whether the certificate rotated legitimately or investigate potential MITM/spoofing.",
        cwe="CWE-295",
    ),
    "TLS018": Rule(
        id="TLS018",
        severity="warning",
        category="transport-security",
        title="Missing or weak Strict-Transport-Security (HSTS) header",
        description="Server TLS configuration omits HSTS or sets max-age below 15768000 seconds (6 months).",
        remediation="Send Strict-Transport-Security: max-age=31536000; includeSubDomains over HTTPS.",
        cwe="CWE-319",
    ),
    "TLS019": Rule(
        id="TLS019",
        severity="error",
        category="certificate-trust",
        title="Upstream TLS certificate verification disabled",
        description="Reverse proxy or backend TLS config disables certificate verification.",
        remediation="Enable strict upstream certificate verification and configure trusted CA roots.",
        cwe="CWE-295",
    ),
    "TLS020": Rule(
        id="TLS020",
        severity="error",
        category="mtls",
        title="Insecure mTLS client certificate configuration",
        description="Client certificate verification is configured with optional_no_ca or verify none.",
        remediation="Require verified client certificates against an explicit trusted client CA bundle.",
        cwe="CWE-295",
    ),
    "TLS021": Rule(
        id="TLS021",
        severity="error",
        category="protocol",
        title="TLS compression enabled (CRIME)",
        description="Server configuration enables TLS-level compression, exposing endpoints to CRIME attacks.",
        remediation="Disable TLS compression (SSLCompression off).",
        cwe="CWE-310",
    ),
    "TLS022": Rule(
        id="TLS022",
        severity="info",
        category="certificate-format",
        title="Non-v3 X.509 certificate",
        description="Certificate uses X.509 v1 or v2 format and cannot carry standard v3 security extensions.",
        remediation="Issue X.509 v3 certificates with SAN, keyUsage, and basicConstraints extensions.",
        cwe="CWE-295",
    ),
    "TLS023": Rule(
        id="TLS023",
        severity="warning",
        category="cryptography",
        title="Non-PFS or legacy CBC-SHA1 cipher suite accepted",
        description="Endpoint accepts static RSA key exchange (lacking Perfect Forward Secrecy) or legacy CBC-SHA1 cipher suites.",
        remediation="Disable static RSA and CBC-SHA1 cipher suites; enforce ECDHE AEAD suites (AES-GCM / ChaCha20-Poly1305).",
        cwe="CWE-327",
    ),
    "TLS024": Rule(
        id="TLS024",
        severity="warning",
        category="pqc",
        title="No Post-Quantum hybrid key exchange (HNDL exposure)",
        description="Endpoint negotiates only classical key exchange and lacks NIST FIPS 203 ML-KEM hybrid groups (X25519MLKEM768 / SecP256r1MLKEM768), leaving traffic exposed to Harvest-Now-Decrypt-Later attacks.",
        remediation="Enable TLS 1.3 with NIST FIPS 203 hybrid key exchange (X25519MLKEM768, IANA 0x11ec) on your TLS terminator or CDN.",
        cwe="CWE-327",
    ),
    "TLS025": Rule(
        id="TLS025",
        severity="info",
        category="pqc",
        title="Draft-only Post-Quantum key exchange (legacy Kyber768Draft00)",
        description="Endpoint supports legacy X25519Kyber768Draft00 (0x6399) but does not negotiate standardized NIST FIPS 203 X25519MLKEM768 (0x11ec) or SecP256r1MLKEM768 (0x11eb).",
        remediation="Upgrade TLS stack (OpenSSL 3.5+, BoringSSL, Go 1.24+, Cloudflare/Envoy) to enable standardized X25519MLKEM768 (0x11ec).",
        cwe="CWE-327",
    ),
    "TLS026": Rule(
        id="TLS026",
        severity="info",
        category="pqc",
        title="Quantum-vulnerable certificate key or signature algorithm",
        description="Certificate uses classical public-key cryptography (RSA/ECDSA/EdDSA) vulnerable to quantum attacks rather than NIST FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA), or falls below CNSA 2.0 transitional key strength.",
        remediation="Plan PKI migration toward NIST FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) certificates; use RSA >= 3072 or ECDSA P-384 with SHA-384 as CNSA 2.0 transitional posture.",
        cwe="CWE-326",
    ),
    "TLS027": Rule(
        id="TLS027",
        severity="info",
        category="pqc",
        title="Server TLS config lacks Post-Quantum hybrid key-exchange groups",
        description="Server TLS configuration disables TLS 1.3 or restricts key-exchange groups without enabling NIST FIPS 203 ML-KEM hybrid groups (X25519MLKEM768 / SecP256r1MLKEM768).",
        remediation="Enable TLSv1.3 and include X25519MLKEM768 (or SecP256r1MLKEM768) in configured TLS key-exchange groups/curves.",
        cwe="CWE-327",
    ),
    "TLS028": Rule(
        id="TLS028",
        severity="info",
        category="revocation",
        title="OCSP stapling not negotiated on live endpoint",
        description="Server did not acknowledge TLS status_request (0x0005) OCSP stapling during the TLS handshake.",
        remediation="Enable OCSP stapling on the TLS server/load balancer to provide privacy-preserving revocation status.",
        cwe="CWE-299",
    ),
    "TLS029": Rule(
        id="TLS029",
        severity="info",
        category="certificate-transparency",
        title="No Certificate Transparency SCTs delivered via TLS extension or certificate",
        description="Neither the leaf certificate nor the TLS signed_certificate_timestamp (0x0012) extension provided SCTs.",
        remediation="Use certificates with embedded CT SCTs or enable TLS SCT extension delivery on the server.",
        cwe="CWE-295",
    ),
    "TLS030": Rule(
        id="TLS030",
        severity="info",
        category="protocol",
        title="ALPN negotiation missing",
        description="Live TLS endpoint did not negotiate Application-Layer Protocol Negotiation (0x0010) when offered h2 and http/1.1.",
        remediation="Enable ALPN on the TLS endpoint (e.g. HTTP/2 via h2 with http/1.1 fallback).",
        cwe="CWE-327",
    ),
}

SEVERITY_ORDER = {"info": 1, "warning": 2, "error": 3}


def severity_meets(severity: str, threshold: str) -> bool:
    return SEVERITY_ORDER.get(severity, 0) >= SEVERITY_ORDER.get(threshold, 99)
