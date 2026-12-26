"""Pure-Python RFC 5280 ASN.1 DER X.509 certificate parser and offline auditor.

Zero external dependencies: inspects PEM/DER certificates and chains without
requiring OpenSSL CLI or third-party cryptography packages.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .rules import Finding

PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----",
    re.MULTILINE,
)

SIG_OIDS: dict[str, tuple[str, bool]] = {
    "1.2.840.113549.1.1.2": ("md2WithRSAEncryption", True),
    "1.2.840.113549.1.1.4": ("md5WithRSAEncryption", True),
    "1.2.840.113549.1.1.5": ("sha1WithRSAEncryption", True),
    "1.2.840.113549.1.1.10": ("rsassa-pss", False),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", False),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", False),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", False),
    "1.2.840.10040.4.3": ("dsa-with-sha1", True),
    "1.2.840.10045.4.1": ("ecdsa-with-SHA1", True),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", False),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", False),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", False),
    "1.3.101.112": ("Ed25519", False),
    "1.3.101.113": ("Ed448", False),
    # NIST FIPS 204 (ML-DSA)
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", False),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", False),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", False),
    # NIST FIPS 205 (SLH-DSA)
    "2.16.840.1.101.3.4.3.20": ("SLH-DSA-SHA2-128s", False),
    "2.16.840.1.101.3.4.3.21": ("SLH-DSA-SHA2-128f", False),
    "2.16.840.1.101.3.4.3.22": ("SLH-DSA-SHA2-192s", False),
    "2.16.840.1.101.3.4.3.23": ("SLH-DSA-SHA2-192f", False),
    "2.16.840.1.101.3.4.3.24": ("SLH-DSA-SHA2-256s", False),
    "2.16.840.1.101.3.4.3.25": ("SLH-DSA-SHA2-256f", False),
    "2.16.840.1.101.3.4.3.26": ("SLH-DSA-SHAKE-128s", False),
    "2.16.840.1.101.3.4.3.27": ("SLH-DSA-SHAKE-128f", False),
    "2.16.840.1.101.3.4.3.28": ("SLH-DSA-SHAKE-192s", False),
    "2.16.840.1.101.3.4.3.29": ("SLH-DSA-SHAKE-192f", False),
    "2.16.840.1.101.3.4.3.30": ("SLH-DSA-SHAKE-256s", False),
    "2.16.840.1.101.3.4.3.31": ("SLH-DSA-SHAKE-256f", False),
}

PK_OIDS: dict[str, str] = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    # NIST FIPS 204 (ML-DSA)
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    # NIST FIPS 205 (SLH-DSA)
    "2.16.840.1.101.3.4.3.20": "SLH-DSA",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA",
}

EC_CURVE_OIDS: dict[str, tuple[str, int]] = {
    "1.2.840.10045.3.1.1": ("prime192v1", 192),
    "1.3.132.0.33": ("secp224r1", 224),
    "1.2.840.10045.3.1.7": ("secp256r1", 256),
    "1.3.132.0.34": ("secp384r1", 384),
    "1.3.132.0.35": ("secp521r1", 521),
    "1.3.132.0.10": ("secp256k1", 256),
}

ATTR_OIDS: dict[str, str] = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
}

EXT_BASIC_CONSTRAINTS = "2.5.29.19"
EXT_SAN = "2.5.29.17"
EXT_EKU = "2.5.29.37"
EXT_SCT_LIST = "1.3.6.1.4.1.11129.2.4.2"

EKU_OIDS: dict[str, str] = {
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.8": "timeStamping",
    "1.3.6.1.5.5.7.3.9": "OCSPSigning",
}


class ASN1Error(ValueError):
    """Raised on malformed ASN.1 DER input."""


@dataclass
class ASN1Node:
    tag: int
    raw: bytes
    value: bytes
    children: list[ASN1Node] = field(default_factory=list)


def parse_der(data: bytes, offset: int = 0) -> tuple[ASN1Node, int]:
    """Parse one ASN.1 DER TLV starting at offset."""
    if offset >= len(data):
        raise ASN1Error("Unexpected end of DER data")
    start = offset
    tag = data[offset]
    offset += 1
    if (tag & 0x1F) == 0x1F:
        while offset < len(data) and (data[offset] & 0x80):
            offset += 1
        offset += 1
    if offset >= len(data):
        raise ASN1Error("Truncated DER length")
    first_len = data[offset]
    offset += 1
    if first_len == 0x80:
        raise ASN1Error("Indefinite length encoding is not valid DER")
    if first_len < 0x80:
        length = first_len
    else:
        num_bytes = first_len & 0x7F
        if offset + num_bytes > len(data):
            raise ASN1Error("Truncated multi-byte DER length")
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        offset += num_bytes
    end = offset + length
    if end > len(data):
        raise ASN1Error("DER value extends past end of buffer")
    val = data[offset:end]
    raw = data[start:end]
    children: list[ASN1Node] = []
    if tag & 0x20:
        pos = 0
        while pos < len(val):
            child, pos = parse_der(val, pos)
            children.append(child)
    return ASN1Node(tag=tag, raw=raw, value=val, children=children), end


def decode_oid(raw_val: bytes) -> str:
    if not raw_val:
        return ""
    first = raw_val[0]
    parts = [first // 40, first % 40]
    acc = 0
    for b in raw_val[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(acc)
            acc = 0
    return ".".join(str(p) for p in parts)


def decode_time(node: ASN1Node) -> dt.datetime:
    text = node.value.decode("ascii")
    if node.tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
        if text.endswith("Z"):
            text = text[:-1]
        yy = int(text[0:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        return dt.datetime(
            year, int(text[2:4]), int(text[4:6]), int(text[6:8]), int(text[8:10]),
            int(text[10:12]) if len(text) >= 12 else 0, tzinfo=dt.timezone.utc
        )
    if node.tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSSZ
        if text.endswith("Z"):
            text = text[:-1]
        text = text.split(".", 1)[0]
        return dt.datetime(
            int(text[0:4]), int(text[4:6]), int(text[6:8]), int(text[8:10]), int(text[10:12]),
            int(text[12:14]) if len(text) >= 14 else 0, tzinfo=dt.timezone.utc
        )
    raise ASN1Error(f"Unsupported ASN.1 time tag: 0x{node.tag:02x}")


def decode_name(node: ASN1Node) -> tuple[str, dict[str, list[str]]]:
    parts: list[str] = []
    attrs: dict[str, list[str]] = {}
    for rdn in node.children:
        for atv in rdn.children:
            if len(atv.children) >= 2:
                oid = decode_oid(atv.children[0].value)
                label = ATTR_OIDS.get(oid, oid)
                val_node = atv.children[1]
                if val_node.tag == 0x1E:
                    val = val_node.value.decode("utf-16-be", errors="replace")
                else:
                    val = val_node.value.decode("utf-8", errors="replace")
                parts.append(f"{label}={val}")
                attrs.setdefault(label, []).append(val)
    return ", ".join(parts), attrs


def _parse_spki(spki_node: ASN1Node) -> tuple[str, int | None, str]:
    alg_seq = spki_node.children[0]
    alg_oid = decode_oid(alg_seq.children[0].value)
    key_type = PK_OIDS.get(alg_oid, alg_oid)
    bit_string = spki_node.children[1].value
    if not bit_string:
        return key_type, None, ""
    key_bytes = bit_string[1:]
    if key_type in ("RSA", "RSA-PSS"):
        try:
            rsa_seq, _ = parse_der(key_bytes, 0)
            modulus = int.from_bytes(rsa_seq.children[0].value, "big")
            return key_type, modulus.bit_length(), ""
        except Exception:
            return key_type, None, ""
    if key_type == "EC":
        if len(alg_seq.children) >= 2 and alg_seq.children[1].tag == 0x06:
            curve_oid = decode_oid(alg_seq.children[1].value)
            curve_name, bits = EC_CURVE_OIDS.get(curve_oid, (curve_oid, 0))
            return "EC", bits or None, curve_name
        return "EC", None, ""
    if key_type == "Ed25519":
        return "Ed25519", 256, "Ed25519"
    if key_type == "Ed448":
        return "Ed448", 456, "Ed448"
    if key_type == "DSA":
        return "DSA", None, ""
    return key_type, None, ""


@dataclass
class CertificateInfo:
    version: int
    serial_hex: str
    signature_oid: str
    signature_alg: str
    signature_weak: bool
    issuer: str
    subject: str
    issuer_attrs: dict[str, list[str]]
    subject_attrs: dict[str, list[str]]
    not_before: dt.datetime
    not_after: dt.datetime
    key_type: str
    key_bits: int | None
    key_detail: str
    sha256_fingerprint: str
    spki_sha256_pin: str
    is_ca: bool = False
    has_basic_constraints: bool = False
    san_dns: list[str] = field(default_factory=list)
    san_ips: list[str] = field(default_factory=list)
    san_uris: list[str] = field(default_factory=list)
    has_san_ext: bool = False
    ekus: list[str] = field(default_factory=list)
    has_sct: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "serial": self.serial_hex,
            "signature_algorithm": self.signature_alg,
            "issuer": self.issuer,
            "subject": self.subject,
            "not_before": self.not_before.isoformat(),
            "not_after": self.not_after.isoformat(),
            "key_type": self.key_type,
            "key_bits": self.key_bits,
            "key_detail": self.key_detail,
            "sha256_fingerprint": self.sha256_fingerprint,
            "spki_sha256_pin": self.spki_sha256_pin,
            "is_ca": self.is_ca,
            "san_dns": self.san_dns,
            "san_ips": self.san_ips,
            "ekus": self.ekus,
            "has_sct": self.has_sct,
        }


def parse_certificate_der(der_bytes: bytes) -> CertificateInfo:
    root, _ = parse_der(der_bytes, 0)
    if root.tag != 0x30 or len(root.children) < 3:
        raise ASN1Error("Not a valid X.509 Certificate SEQUENCE")
    tbs = root.children[0]
    if tbs.tag != 0x30:
        raise ASN1Error("Not a valid TBSCertificate SEQUENCE")

    idx = 0
    if tbs.children and tbs.children[0].tag == 0xA0:
        ver_int = int.from_bytes(tbs.children[0].children[0].value, "big")
        version = ver_int + 1
        idx = 1
    else:
        version = 1

    serial_hex = tbs.children[idx].value.hex()
    idx += 1

    sig_seq = tbs.children[idx]
    sig_oid = decode_oid(sig_seq.children[0].value)
    sig_name, sig_weak = SIG_OIDS.get(sig_oid, (sig_oid, False))
    idx += 1

    issuer_str, issuer_attrs = decode_name(tbs.children[idx])
    idx += 1

    validity_seq = tbs.children[idx]
    not_before = decode_time(validity_seq.children[0])
    not_after = decode_time(validity_seq.children[1])
    idx += 1

    subject_str, subject_attrs = decode_name(tbs.children[idx])
    idx += 1

    spki_node = tbs.children[idx]
    key_type, key_bits, key_detail = _parse_spki(spki_node)
    spki_pin = base64.b64encode(hashlib.sha256(spki_node.raw).digest()).decode("ascii")
    idx += 1

    cert_fp = hashlib.sha256(der_bytes).hexdigest()

    info = CertificateInfo(
        version=version,
        serial_hex=serial_hex,
        signature_oid=sig_oid,
        signature_alg=sig_name,
        signature_weak=sig_weak,
        issuer=issuer_str,
        subject=subject_str,
        issuer_attrs=issuer_attrs,
        subject_attrs=subject_attrs,
        not_before=not_before,
        not_after=not_after,
        key_type=key_type,
        key_bits=key_bits,
        key_detail=key_detail,
        sha256_fingerprint=cert_fp,
        spki_sha256_pin=spki_pin,
    )

    for extra in tbs.children[idx:]:
        if extra.tag == 0xA3 and extra.children:
            ext_seq = extra.children[0]
            for ext in ext_seq.children:
                if len(ext.children) < 2:
                    continue
                ext_oid = decode_oid(ext.children[0].value)
                ext_val = ext.children[-1].value
                if ext_oid == EXT_BASIC_CONSTRAINTS:
                    info.has_basic_constraints = True
                    try:
                        bc_seq, _ = parse_der(ext_val, 0)
                        if bc_seq.children and bc_seq.children[0].tag == 0x01:
                            info.is_ca = bc_seq.children[0].value != bytes([0])
                    except ASN1Error:
                        pass
                elif ext_oid == EXT_SAN:
                    info.has_san_ext = True
                    try:
                        san_seq, _ = parse_der(ext_val, 0)
                        for gn in san_seq.children:
                            if gn.tag == 0x82:
                                info.san_dns.append(gn.value.decode("ascii", errors="replace"))
                            elif gn.tag == 0x87 and len(gn.value) in (4, 16):
                                info.san_ips.append(str(ipaddress.ip_address(gn.value)))
                            elif gn.tag == 0x86:
                                info.san_uris.append(gn.value.decode("ascii", errors="replace"))
                    except ASN1Error:
                        pass
                elif ext_oid == EXT_EKU:
                    try:
                        eku_seq, _ = parse_der(ext_val, 0)
                        for oid_node in eku_seq.children:
                            eoid = decode_oid(oid_node.value)
                            info.ekus.append(EKU_OIDS.get(eoid, eoid))
                    except ASN1Error:
                        pass
                elif ext_oid == EXT_SCT_LIST:
                    info.has_sct = True
    return info


def load_certificates_from_bytes(data: bytes) -> list[CertificateInfo]:
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        text = ""
    matches = PEM_CERT_RE.findall(text) if text else []
    if matches:
        certs: list[CertificateInfo] = []
        for b64_body in matches:
            der = base64.b64decode("".join(b64_body.split()))
            certs.append(parse_certificate_der(der))
        return certs
    return [parse_certificate_der(data)]


def load_certificates_from_path(path: Path) -> list[CertificateInfo]:
    return load_certificates_from_bytes(path.read_bytes())


def audit_certificate(
    cert: CertificateInfo,
    target: str,
    *,
    is_leaf: bool = True,
    warn_days: int = 30,
    require_mtls: bool = False,
    expected_pin_sha256: str | None = None,
    expected_spki_pin: str | None = None,
    now: dt.datetime | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    current = now or dt.datetime.now(dt.timezone.utc)

    if cert.not_after <= current:
        findings.append(
            Finding(
                rule_id="TLS001",
                severity="error",
                message=f"Certificate '{cert.subject}' expired on {cert.not_after.date().isoformat()}.",
                target=target,
                evidence={"not_after": cert.not_after.isoformat()},
            )
        )
    else:
        days_left = (cert.not_after - current).total_seconds() / 86400.0
        if days_left <= warn_days:
            findings.append(
                Finding(
                    rule_id="TLS002",
                    severity="warning",
                    message=f"Certificate '{cert.subject}' expires in {days_left:.1f} days ({cert.not_after.date().isoformat()}).",
                    target=target,
                    evidence={"days_left": round(days_left, 1), "not_after": cert.not_after.isoformat()},
                )
            )

    if cert.not_before > current:
        findings.append(
            Finding(
                rule_id="TLS003",
                severity="error",
                message=f"Certificate '{cert.subject}' is not valid until {cert.not_before.isoformat()}.",
                target=target,
                evidence={"not_before": cert.not_before.isoformat()},
            )
        )

    if is_leaf:
        lifetime_days = (cert.not_after - cert.not_before).total_seconds() / 86400.0
        if lifetime_days > 398:
            findings.append(
                Finding(
                    rule_id="TLS004",
                    severity="warning",
                    message=f"Leaf certificate lifetime is {int(lifetime_days)} days (> 398-day CA/B Forum limit).",
                    target=target,
                    evidence={"lifetime_days": int(lifetime_days)},
                )
            )

    if cert.signature_weak:
        findings.append(
            Finding(
                rule_id="TLS005",
                severity="error",
                message=f"Certificate uses weak signature algorithm '{cert.signature_alg}'.",
                target=target,
                evidence={"signature_algorithm": cert.signature_alg},
            )
        )

    if cert.key_type in ("RSA", "RSA-PSS") and cert.key_bits is not None and cert.key_bits < 2048:
        findings.append(
            Finding(
                rule_id="TLS006",
                severity="error",
                message=f"Certificate uses weak RSA key size ({cert.key_bits} bits; minimum 2048).",
                target=target,
                evidence={"key_type": cert.key_type, "key_bits": cert.key_bits},
            )
        )
    elif cert.key_type == "DSA":
        findings.append(
            Finding(
                rule_id="TLS006",
                severity="error",
                message="Certificate uses deprecated DSA public key algorithm.",
                target=target,
                evidence={"key_type": "DSA"},
            )
        )
    elif cert.key_type == "EC" and cert.key_bits is not None and cert.key_bits < 224:
        findings.append(
            Finding(
                rule_id="TLS006",
                severity="error",
                message=f"Certificate uses weak EC curve '{cert.key_detail}' ({cert.key_bits} bits).",
                target=target,
                evidence={"key_type": "EC", "curve": cert.key_detail, "key_bits": cert.key_bits},
            )
        )

    if cert.version < 3:
        findings.append(
            Finding(
                rule_id="TLS022",
                severity="info",
                message=f"Certificate uses X.509 v{cert.version}; X.509 v3 is required for modern extensions.",
                target=target,
                evidence={"version": cert.version},
            )
        )

    if is_leaf:
        if not cert.has_san_ext or (not cert.san_dns and not cert.san_ips and not cert.san_uris):
            findings.append(
                Finding(
                    rule_id="TLS007",
                    severity="error",
                    message="Leaf certificate has no Subject Alternative Name (SAN) entries.",
                    target=target,
                )
            )
        else:
            for name in cert.san_dns:
                if name == "*" or name.startswith("*.*") or name.count("*") > 1 or (name.startswith("*.") and name.count(".") < 2):
                    findings.append(
                        Finding(
                            rule_id="TLS008",
                            severity="warning",
                            message=f"Overbroad or malformed wildcard SAN '{name}'.",
                            target=target,
                            evidence={"san": name},
                        )
                    )

        if cert.issuer and cert.issuer == cert.subject:
            findings.append(
                Finding(
                    rule_id="TLS009",
                    severity="warning",
                    message=f"Leaf certificate '{cert.subject}' is self-signed (issuer equals subject).",
                    target=target,
                )
            )

        if cert.is_ca:
            findings.append(
                Finding(
                    rule_id="TLS010",
                    severity="error",
                    message="Leaf certificate sets basicConstraints CA:TRUE.",
                    target=target,
                )
            )

        if cert.ekus:
            if "serverAuth" not in cert.ekus and not require_mtls:
                findings.append(
                    Finding(
                        rule_id="TLS011",
                        severity="warning",
                        message=f"Leaf certificate EKU ({', '.join(cert.ekus)}) does not include serverAuth.",
                        target=target,
                        evidence={"ekus": cert.ekus},
                    )
                )
            if require_mtls and "clientAuth" not in cert.ekus:
                findings.append(
                    Finding(
                        rule_id="TLS011",
                        severity="warning",
                        message=f"mTLS requested but certificate EKU ({', '.join(cert.ekus)}) does not include clientAuth.",
                        target=target,
                        evidence={"ekus": cert.ekus},
                    )
                )

        if not cert.has_sct and cert.issuer != cert.subject:
            findings.append(
                Finding(
                    rule_id="TLS012",
                    severity="info",
                    message="Leaf certificate has no embedded Certificate Transparency SCT extension.",
                    target=target,
                )
            )

        if expected_pin_sha256:
            norm_exp = expected_pin_sha256.lower().replace(":", "").strip()
            if cert.sha256_fingerprint.lower() != norm_exp:
                findings.append(
                    Finding(
                        rule_id="TLS017",
                        severity="error",
                        message=f"Certificate SHA-256 fingerprint mismatch (got {cert.sha256_fingerprint[:16]}..., expected {norm_exp[:16]}...).",
                        target=target,
                        evidence={"actual": cert.sha256_fingerprint, "expected": norm_exp},
                    )
                )
        if expected_spki_pin:
            norm_spki = expected_spki_pin.strip()
            if norm_spki.startswith("sha256//"):
                norm_spki = norm_spki[len("sha256//"):]
            if cert.spki_sha256_pin != norm_spki:
                findings.append(
                    Finding(
                        rule_id="TLS017",
                        severity="error",
                        message="Certificate SPKI SHA-256 pin mismatch.",
                        target=target,
                        evidence={"actual": cert.spki_sha256_pin, "expected": norm_spki},
                    )
                )

    return findings


def audit_certificate_chain(
    certs: list[CertificateInfo],
    target: str,
    *,
    warn_days: int = 30,
    require_mtls: bool = False,
    expected_pin_sha256: str | None = None,
    expected_spki_pin: str | None = None,
    now: dt.datetime | None = None,
) -> list[Finding]:
    if not certs:
        return []
    findings: list[Finding] = []
    findings.extend(
        audit_certificate(
            certs[0],
            target,
            is_leaf=True,
            warn_days=warn_days,
            require_mtls=require_mtls,
            expected_pin_sha256=expected_pin_sha256,
            expected_spki_pin=expected_spki_pin,
            now=now,
        )
    )
    for i in range(len(certs) - 1):
        child = certs[i]
        parent = certs[i + 1]
        if child.issuer != parent.subject:
            findings.append(
                Finding(
                    rule_id="TLS013",
                    severity="error",
                    message=(
                        f"Chain link {i}->{i+1} mismatch: '{child.subject}' issuer '{child.issuer}' "
                        f"does not match next certificate subject '{parent.subject}'."
                    ),
                    target=target,
                    evidence={"position": i, "issuer": child.issuer, "next_subject": parent.subject},
                )
            )
        findings.extend(
            audit_certificate(
                parent,
                f"{target}[chain:{i+1}]",
                is_leaf=False,
                warn_days=warn_days,
                now=now,
            )
        )
    return findings
