"""Post-Quantum Cryptography (PQC) readiness evaluation (NIST FIPS 203/204/205 & CNSA 2.0)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .rules import Finding
from .tls_probe import EndpointProbeResult
from .x509 import CertificateInfo

PQC_KEY_TYPES = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA"}
PQC_SIG_PREFIXES = ("ML-DSA", "SLH-DSA")

PQC_CONFIG_GROUPS = (
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "X25519Kyber768Draft00",
    "MLKEM768",
    "MLKEM1024",
)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 50:
        return "C"
    if score >= 25:
        return "D"
    return "F"


def is_pqc_certificate(cert: CertificateInfo) -> bool:
    if cert.key_type in PQC_KEY_TYPES:
        return True
    if any(cert.signature_alg.startswith(p) for p in PQC_SIG_PREFIXES):
        return True
    return False


def is_cnsa2_transitional_cert(cert: CertificateInfo) -> bool:
    """Return True if classical certificate meets CNSA 2.0 transitional strength (RSA >= 3072, EC >= P-384, or Ed448)."""
    if is_pqc_certificate(cert):
        return True
    if cert.key_type in ("RSA", "RSA-PSS") and (cert.key_bits or 0) >= 3072:
        return True
    if cert.key_type == "EC" and (cert.key_bits or 0) >= 384:
        return True
    if cert.key_type == "Ed448":
        return True
    return False


def evaluate_cert_pqc(cert: CertificateInfo, target: str) -> tuple[dict[str, Any], list[Finding]]:
    """Compute PQC readiness summary and TLS026 findings for an X.509 certificate."""
    findings: list[Finding] = []
    recs: list[str] = []

    if is_pqc_certificate(cert):
        cert_status = "pqc-ready"
        score = 100
        cnsa2_ok = True
    elif cert.signature_weak or (cert.key_type in ("RSA", "RSA-PSS") and (cert.key_bits or 0) < 2048) or cert.key_type == "DSA":
        cert_status = "weak"
        score = 0
        cnsa2_ok = False
        findings.append(
            Finding(
                rule_id="TLS026",
                severity="info",
                message=(
                    f"Certificate uses weak classical cryptography ({cert.key_type} {cert.key_bits or 'unknown'}-bit, "
                    f"{cert.signature_alg}); migrate to CNSA 2.0 transitional keys and NIST FIPS 204/205 PQC signatures."
                ),
                target=target,
                evidence={"key_type": cert.key_type, "key_bits": cert.key_bits, "signature_algorithm": cert.signature_alg},
            )
        )
        recs.append("Immediately replace weak classical key/signature; adopt RSA >= 3072 / ECDSA P-384 now and plan ML-DSA (FIPS 204) migration.")
    elif is_cnsa2_transitional_cert(cert):
        cert_status = "transitional"
        score = 50
        cnsa2_ok = True
        findings.append(
            Finding(
                rule_id="TLS026",
                severity="info",
                message=(
                    f"Certificate uses CNSA 2.0 transitional classical key ({cert.key_type} {cert.key_bits or ''}-bit, "
                    f"{cert.signature_alg}) which remains quantum-vulnerable until migrated to NIST FIPS 204 (ML-DSA) or FIPS 205 (SLH-DSA)."
                ),
                target=target,
                evidence={
                    "key_type": cert.key_type,
                    "key_bits": cert.key_bits,
                    "signature_algorithm": cert.signature_alg,
                    "cnsa2_transitional": True,
                },
            )
        )
        recs.append("Track CA support for NIST FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA) certificates for full quantum resistance.")
    else:
        cert_status = "quantum-vulnerable"
        score = 25
        cnsa2_ok = False
        findings.append(
            Finding(
                rule_id="TLS026",
                severity="info",
                message=(
                    f"Certificate uses quantum-vulnerable classical cryptography ({cert.key_type} {cert.key_bits or 'unknown'}-bit, "
                    f"{cert.signature_alg}) below CNSA 2.0 transitional strength (RSA >= 3072 / ECDSA P-384) and lacks FIPS 204/205 PQC signatures."
                ),
                target=target,
                evidence={
                    "key_type": cert.key_type,
                    "key_bits": cert.key_bits,
                    "signature_algorithm": cert.signature_alg,
                    "cnsa2_transitional": False,
                },
            )
        )
        recs.append("Upgrade classical certificates to ECDSA P-384 / RSA-3072 (CNSA 2.0 transitional) and prepare for NIST FIPS 204 ML-DSA.")

    summary: dict[str, Any] = {
        "score": score,
        "grade": _grade(score),
        "status": cert_status,
        "certificate_quantum_status": cert_status,
        "cnsa2_transitional_key": cnsa2_ok,
        "key_type": cert.key_type,
        "key_bits": cert.key_bits,
        "signature_algorithm": cert.signature_alg,
        "standards": ["NIST-FIPS-204", "NIST-FIPS-205", "CNSA-2.0"],
        "recommendations": recs,
    }
    return summary, findings


def evaluate_live_pqc(
    probe: EndpointProbeResult | None,
    cert: CertificateInfo | None,
    target: str,
) -> tuple[dict[str, Any], list[Finding]]:
    """Compute PQC readiness summary and TLS024/TLS025/TLS026 findings for a live TLS endpoint."""
    findings: list[Finding] = []
    recs: list[str] = []

    kex_status = probe.pqc_kex_status if probe else "not-applicable"
    tls13_supported = bool(probe and "TLSv1.3" in probe.protocols_supported)

    score = 0
    if tls13_supported:
        score += 20

    if kex_status == "supported":
        score += 50
        hndl_risk = "low"
    elif kex_status == "draft-only":
        score += 25
        hndl_risk = "medium"
        findings.append(
            Finding(
                rule_id="TLS025",
                severity="info",
                message=(
                    f"Endpoint negotiated draft-only PQC key exchange '{probe.pqc_negotiated_group}' "
                    f"({probe.pqc_negotiated_group_id}); upgrade to standardized NIST FIPS 203 X25519MLKEM768 (0x11ec)."
                ),
                target=target,
                evidence={
                    "pqc_kex_status": kex_status,
                    "group": probe.pqc_negotiated_group if probe else None,
                    "group_id": probe.pqc_negotiated_group_id if probe else None,
                },
            )
        )
        recs.append("Upgrade TLS stack to negotiate standardized NIST FIPS 203 X25519MLKEM768 (0x11ec) instead of Kyber768Draft00 (0x6399).")
    else:
        hndl_risk = "high"
        if kex_status == "classical-only":
            findings.append(
                Finding(
                    rule_id="TLS024",
                    severity="warning",
                    message=(
                        f"Endpoint {target} negotiates classical-only key exchange with no NIST FIPS 203 ML-KEM hybrid KEX "
                        "(X25519MLKEM768 / SecP256r1MLKEM768), exposing recorded traffic to Harvest-Now-Decrypt-Later (HNDL) attacks."
                    ),
                    target=target,
                    evidence={
                        "pqc_kex_status": kex_status,
                        "tls13_supported": tls13_supported,
                        "hndl_risk": hndl_risk,
                    },
                )
            )
            recs.append("Enable TLS 1.3 with X25519MLKEM768 (IANA 0x11ec) hybrid key exchange to mitigate Harvest-Now-Decrypt-Later (HNDL) risk.")

    cert_status = "unknown"
    cnsa2_ok = False
    if cert is not None:
        cert_summary, cert_findings = evaluate_cert_pqc(cert, target)
        cert_status = cert_summary["certificate_quantum_status"]
        cnsa2_ok = cert_summary["cnsa2_transitional_key"]
        findings.extend(cert_findings)
        recs.extend(cert_summary["recommendations"])
        if cert_status == "pqc-ready":
            score += 30
        elif cert_status == "transitional":
            score += 15
        elif cert_status == "quantum-vulnerable":
            score += 5

    overall_status = (
        "pqc-ready"
        if (kex_status == "supported" and cert_status == "pqc-ready")
        else ("hybrid-kex-ready" if kex_status == "supported" else kex_status)
    )

    summary: dict[str, Any] = {
        "score": min(100, score),
        "grade": _grade(min(100, score)),
        "status": overall_status,
        "kex_status": kex_status,
        "negotiated_pqc_group": probe.pqc_negotiated_group if probe else None,
        "negotiated_pqc_group_id": probe.pqc_negotiated_group_id if probe else None,
        "pqc_via_hrr": probe.pqc_via_hrr if probe else False,
        "tls13_supported": tls13_supported,
        "hndl_risk": hndl_risk,
        "certificate_quantum_status": cert_status,
        "cnsa2_transitional_key": cnsa2_ok,
        "standards": ["NIST-FIPS-203", "NIST-FIPS-204", "NIST-FIPS-205", "CNSA-2.0"],
        "recommendations": recs,
    }
    return summary, findings


def evaluate_config_pqc(
    text: str,
    target: str,
    *,
    has_deprecated_protocols: bool = False,
) -> tuple[dict[str, Any], list[Finding]]:
    """Evaluate server TLS configuration text for TLS 1.3 and PQC hybrid key-exchange readiness."""
    findings: list[Finding] = []
    recs: list[str] = []
    lower = text.lower()

    tls13_mentioned = any(tok in lower for tok in ("tlsv1.3", "tlsv1_3", "tls1.3", "tls_v1_3"))
    pqc_groups_found = [g for g in PQC_CONFIG_GROUPS if g.lower() in lower]
    has_std_pqc = any(g in pqc_groups_found for g in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024"))
    has_draft_only = bool(pqc_groups_found) and not has_std_pqc

    score = 0
    if tls13_mentioned:
        score += 30
    if has_std_pqc:
        score += 50
    elif has_draft_only:
        score += 25
    if not has_deprecated_protocols:
        score += 20

    if not has_std_pqc:
        if has_draft_only:
            status = "draft-only"
            findings.append(
                Finding(
                    rule_id="TLS027",
                    severity="info",
                    message=(
                        f"Server TLS config references draft PQC group(s) ({', '.join(pqc_groups_found)}) "
                        "without standardized NIST FIPS 203 X25519MLKEM768 / SecP256r1MLKEM768."
                    ),
                    target=target,
                    evidence={"pqc_groups_found": pqc_groups_found, "tls13_configured": tls13_mentioned},
                )
            )
            recs.append("Update configured TLS groups from draft Kyber768 to standardized X25519MLKEM768 (IANA 0x11ec).")
        else:
            status = "classical-only"
            findings.append(
                Finding(
                    rule_id="TLS027",
                    severity="info",
                    message=(
                        "Server TLS configuration does not explicitly configure NIST FIPS 203 Post-Quantum hybrid "
                        "key-exchange groups (X25519MLKEM768 / SecP256r1MLKEM768)."
                    ),
                    target=target,
                    evidence={"pqc_groups_found": [], "tls13_configured": tls13_mentioned},
                )
            )
            recs.append("Enable TLSv1.3 and configure X25519MLKEM768 (e.g. ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;).")
    else:
        status = "hybrid-kex-ready"

    summary: dict[str, Any] = {
        "score": min(100, score),
        "grade": _grade(min(100, score)),
        "status": status,
        "tls13_configured": tls13_mentioned,
        "pqc_groups_configured": pqc_groups_found,
        "hndl_risk": "low" if has_std_pqc else ("medium" if has_draft_only else "high"),
        "standards": ["NIST-FIPS-203", "CNSA-2.0"],
        "recommendations": recs,
    }
    return summary, findings
