"""SSRF-safe live TLS endpoint verification."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from .rules import Finding
from .x509 import CertificateInfo, audit_certificate, parse_certificate_der

BLOCKED_SUFFIXES = (
    ".local",
    ".localhost",
    ".internal",
    ".ts.net",
    ".lan",
    ".home",
    ".home.arpa",
    ".corp",
    ".intranet",
)

DEPRECATED_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
WEAK_CIPHER_RE = re.compile(
    r"(?:^|[-_])(RC4|3DES|DES|NULL|EXPORT|EXP|MD5|aNULL|eNULL|ADH|AECDH)(?:$|[-_])",
    re.IGNORECASE,
)


class SSRFError(ValueError):
    """Raised when a target resolves to a blocked/private/local address."""


def parse_target(raw_target: str, default_port: int = 443) -> tuple[str, int]:
    """Parse host, host:port, or https://host[:port]/path into (host, port)."""
    cleaned = raw_target.strip()
    if not cleaned:
        raise ValueError("Empty target")
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = parsed.hostname or ""
        port = parsed.port or default_port
    else:
        if cleaned.startswith("["):
            end = cleaned.find("]")
            if end == -1:
                raise ValueError(f"Invalid IPv6 host: {cleaned}")
            host = cleaned[1:end]
            rest = cleaned[end + 1 :]
            port = int(rest[1:]) if rest.startswith(":") else default_port
        elif ":" in cleaned:
            host, port_s = cleaned.rsplit(":", 1)
            port = int(port_s)
        else:
            host = cleaned
            port = default_port
    host = host.strip().rstrip(".").lower()
    if not host:
        raise ValueError(f"Invalid target: {raw_target}")
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid port: {port}")
    return host, port


def _is_blocked_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.IPv4Network("100.64.0.0/10"):
        return True
    return False


def validate_public_host(host: str) -> list[str]:
    """Validate that host is public (not local/private/Tailscale) and return resolved public IPs."""
    lower = host.lower().rstrip(".")
    if lower in ("localhost", "ip6-localhost", "ip6-loopback") or any(lower.endswith(s) for s in BLOCKED_SUFFIXES):
        raise SSRFError(f"Refusing to connect to local or private hostname '{host}'.")

    try:
        ipaddress.ip_address(lower)
        if _is_blocked_ip(lower):
            raise SSRFError(f"Refusing to connect to non-public IP address '{host}'.")
        return [lower]
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(lower, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ConnectionError(f"DNS resolution failed for '{host}': {exc}") from exc

    ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        if _is_blocked_ip(addr):
            raise SSRFError(f"Refusing to connect to '{host}': resolved to non-public IP '{addr}'.")
        if addr not in ips:
            ips.append(addr)
    if not ips:
        raise ConnectionError(f"No IP addresses resolved for '{host}'.")
    return ips


@dataclass
class LiveCheckResult:
    host: str
    port: int
    resolved_ip: str
    tls_version: str | None
    cipher_name: str | None
    cipher_bits: int | None
    verified: bool
    verify_error: str | None
    cert: CertificateInfo | None
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "resolved_ip": self.resolved_ip,
            "tls_version": self.tls_version,
            "cipher_name": self.cipher_name,
            "cipher_bits": self.cipher_bits,
            "verified": self.verified,
            "verify_error": self.verify_error,
            "certificate": self.cert.to_dict() if self.cert else None,
            "findings": [f.to_dict() for f in self.findings],
        }


def check_live_endpoint(
    raw_target: str,
    *,
    timeout: float = 8.0,
    warn_days: int = 30,
    require_mtls: bool = False,
    expected_pin_sha256: str | None = None,
    expected_spki_pin: str | None = None,
) -> LiveCheckResult:
    """Connect to a public TLS endpoint, verify trust/protocol/cipher/cert, and return findings."""
    host, port = parse_target(raw_target)
    ips = validate_public_host(host)
    target_label = f"{host}:{port}"
    ip = ips[0]
    findings: list[Finding] = []
    verified = False
    verify_error: str | None = None
    tls_version: str | None = None
    cipher_name: str | None = None
    cipher_bits: int | None = None
    der_bytes: bytes | None = None

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                verified = True
                tls_version = tls_sock.version()
                cipher = tls_sock.cipher()
                if cipher:
                    cipher_name, _, cipher_bits = cipher
                der_bytes = tls_sock.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as exc:
        verify_error = str(exc)
        findings.append(
            Finding(
                rule_id="TLS016",
                severity="error",
                message=f"TLS certificate verification failed for {target_label}: {exc.verify_message}",
                target=target_label,
                evidence={"verify_code": exc.verify_code, "verify_message": exc.verify_message},
            )
        )
        unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified_ctx.check_hostname = False
        unverified_ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
                with unverified_ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    tls_version = tls_sock.version()
                    cipher = tls_sock.cipher()
                    if cipher:
                        cipher_name, _, cipher_bits = cipher
                    der_bytes = tls_sock.getpeercert(binary_form=True)
        except Exception:
            pass
    except (ssl.SSLError, OSError) as exc:
        verify_error = str(exc)
        findings.append(
            Finding(
                rule_id="TLS016",
                severity="error",
                message=f"TLS handshake failed for {target_label}: {exc}",
                target=target_label,
            )
        )

    if tls_version and tls_version in DEPRECATED_PROTOCOLS:
        findings.append(
            Finding(
                rule_id="TLS014",
                severity="error",
                message=f"Endpoint negotiated deprecated protocol '{tls_version}'.",
                target=target_label,
                evidence={"tls_version": tls_version},
            )
        )

    if cipher_name and WEAK_CIPHER_RE.search(cipher_name):
        findings.append(
            Finding(
                rule_id="TLS015",
                severity="error",
                message=f"Endpoint negotiated weak cipher suite '{cipher_name}'.",
                target=target_label,
                evidence={"cipher": cipher_name, "bits": cipher_bits},
            )
        )

    cert_info: CertificateInfo | None = None
    if der_bytes:
        cert_info = parse_certificate_der(der_bytes)
        findings.extend(
            audit_certificate(
                cert_info,
                target_label,
                is_leaf=True,
                warn_days=warn_days,
                require_mtls=require_mtls,
                expected_pin_sha256=expected_pin_sha256,
                expected_spki_pin=expected_spki_pin,
            )
        )

    return LiveCheckResult(
        host=host,
        port=port,
        resolved_ip=ip,
        tls_version=tls_version,
        cipher_name=cipher_name,
        cipher_bits=cipher_bits,
        verified=verified,
        verify_error=verify_error,
        cert=cert_info,
        findings=findings,
    )
