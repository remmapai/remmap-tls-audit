"""SSRF-safe live TLS endpoint verification with multi-protocol, weak cipher, PQC KEX, and extension probing."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlparse

from .pqc import evaluate_live_pqc
from .rules import Finding
from .tls_probe import (
    MAX_PROBES_PER_HOST,
    EndpointProbeResult,
    SocketFactory,
    probe_endpoint,
)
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
    return resolve_host(host, allow_private=False)


def resolve_host(host: str, *, allow_private: bool = False) -> list[str]:
    """Resolve host to IP addresses, enforcing SSRF guard unless allow_private=True."""
    lower = host.lower().rstrip(".")
    if not allow_private:
        if lower in ("localhost", "ip6-localhost", "ip6-loopback") or any(lower.endswith(s) for s in BLOCKED_SUFFIXES):
            raise SSRFError(f"Refusing to connect to local or private hostname '{host}'.")

    try:
        ipaddress.ip_address(lower)
        if not allow_private and _is_blocked_ip(lower):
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
        if not allow_private and _is_blocked_ip(addr):
            raise SSRFError(f"Refusing to connect to '{host}': resolved to non-public IP '{addr}'.")
        if addr not in ips:
            ips.append(addr)
    if not ips:
        raise ConnectionError(f"No IP addresses resolved for '{host}'.")
    return ips


@dataclass
class SSLHandshakeInfo:
    verified: bool
    verify_error: str | None
    tls_version: str | None
    cipher_name: str | None
    cipher_bits: int | None
    der_bytes: bytes | None
    verify_code: int | None = None
    verify_message: str | None = None


SSLHandshakeFn = Callable[[str, int, str, float], SSLHandshakeInfo]


def _default_ssl_handshake(ip: str, port: int, host: str, timeout: float) -> SSLHandshakeInfo:
    verified = False
    verify_error: str | None = None
    verify_code: int | None = None
    verify_message: str | None = None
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
        verify_code = exc.verify_code
        verify_message = exc.verify_message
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

    return SSLHandshakeInfo(
        verified=verified,
        verify_error=verify_error,
        tls_version=tls_version,
        cipher_name=cipher_name,
        cipher_bits=cipher_bits,
        der_bytes=der_bytes,
        verify_code=verify_code,
        verify_message=verify_message,
    )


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
    probe: EndpointProbeResult | None = None
    pqc_readiness: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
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
        if self.probe is not None:
            out["probe"] = self.probe.to_dict()
        if self.pqc_readiness is not None:
            out["pqc_readiness"] = self.pqc_readiness
        return out


def check_live_endpoint(
    raw_target: str,
    *,
    timeout: float = 8.0,
    warn_days: int = 30,
    require_mtls: bool = False,
    expected_pin_sha256: str | None = None,
    expected_spki_pin: str | None = None,
    allow_private: bool = False,
    probe_protocols: bool = True,
    probe_ciphers: bool = True,
    probe_pqc: bool = True,
    max_probes: int = MAX_PROBES_PER_HOST,
    socket_factory: SocketFactory | None = None,
    ssl_handshake_fn: SSLHandshakeFn | None = None,
) -> LiveCheckResult:
    """Connect to a TLS endpoint, verify trust/protocols/ciphers/PQC/extensions/cert, and return findings."""
    host, port = parse_target(raw_target)
    ips = resolve_host(host, allow_private=allow_private)
    target_label = f"{host}:{port}"
    ip = ips[0]
    findings: list[Finding] = []

    hs_fn = ssl_handshake_fn or _default_ssl_handshake
    hs = hs_fn(ip, port, host, timeout)

    if hs.verify_message is not None:
        findings.append(
            Finding(
                rule_id="TLS016",
                severity="error",
                message=f"TLS certificate verification failed for {target_label}: {hs.verify_message}",
                target=target_label,
                evidence={"verify_code": hs.verify_code, "verify_message": hs.verify_message},
            )
        )
    elif hs.verify_error is not None and not hs.verified:
        findings.append(
            Finding(
                rule_id="TLS016",
                severity="error",
                message=f"TLS handshake failed for {target_label}: {hs.verify_error}",
                target=target_label,
            )
        )

    flagged_deprecated_protos: set[str] = set()
    if hs.tls_version and hs.tls_version in DEPRECATED_PROTOCOLS:
        flagged_deprecated_protos.add(hs.tls_version)
        findings.append(
            Finding(
                rule_id="TLS014",
                severity="error",
                message=f"Endpoint negotiated deprecated protocol '{hs.tls_version}'.",
                target=target_label,
                evidence={"tls_version": hs.tls_version},
            )
        )

    if hs.cipher_name and WEAK_CIPHER_RE.search(hs.cipher_name):
        findings.append(
            Finding(
                rule_id="TLS015",
                severity="error",
                message=f"Endpoint negotiated weak cipher suite '{hs.cipher_name}'.",
                target=target_label,
                evidence={"cipher": hs.cipher_name, "bits": hs.cipher_bits},
            )
        )

    cert_info: CertificateInfo | None = None
    if hs.der_bytes:
        cert_info = parse_certificate_der(hs.der_bytes)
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

    probe_res: EndpointProbeResult | None = None
    pqc_readiness: dict[str, Any] | None = None
    if probe_protocols or probe_ciphers or probe_pqc:
        probe_res = probe_endpoint(
            ip,
            port,
            host,
            timeout=min(timeout, 5.0),
            probe_protocols=probe_protocols,
            probe_ciphers=probe_ciphers,
            probe_pqc=probe_pqc,
            max_probes=max_probes,
            socket_factory=socket_factory,
        )

        for proto in probe_res.protocols_supported:
            if proto in DEPRECATED_PROTOCOLS and proto not in flagged_deprecated_protos:
                flagged_deprecated_protos.add(proto)
                findings.append(
                    Finding(
                        rule_id="TLS014",
                        severity="error",
                        message=f"Endpoint accepts deprecated protocol '{proto}' (cipher: {probe_res.protocol_ciphers.get(proto, 'unknown')}).",
                        target=target_label,
                        evidence={
                            "tls_version": proto,
                            "cipher": probe_res.protocol_ciphers.get(proto),
                        },
                    )
                )

        for hit in probe_res.weak_ciphers:
            if hit.severity_tier == "broken":
                findings.append(
                    Finding(
                        rule_id="TLS015",
                        severity="error",
                        message=f"Endpoint accepts broken {hit.cipher_class} cipher suite '{hit.cipher_name}' over {hit.protocol}.",
                        target=target_label,
                        evidence=hit.to_dict(),
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="TLS023",
                        severity="warning",
                        message=f"Endpoint accepts legacy {hit.cipher_class} cipher suite '{hit.cipher_name}' over {hit.protocol}.",
                        target=target_label,
                        evidence=hit.to_dict(),
                    )
                )

        if probe_pqc:
            pqc_readiness, pqc_findings = evaluate_live_pqc(probe_res, cert_info, target_label)
            findings.extend(pqc_findings)

        # Extension checks (only when at least one modern TLS handshake succeeded)
        if probe_res.protocols_supported:
            if not probe_res.ocsp_stapled:
                findings.append(
                    Finding(
                        rule_id="TLS028",
                        severity="info",
                        message="Live endpoint did not negotiate OCSP stapling (TLS status_request 0x0005).",
                        target=target_label,
                    )
                )
            has_embedded_sct = bool(cert_info and cert_info.has_sct)
            if not probe_res.sct_tls_extension and not has_embedded_sct:
                findings.append(
                    Finding(
                        rule_id="TLS029",
                        severity="info",
                        message="No Certificate Transparency SCTs offered via TLS extension (0x0012) or embedded in leaf certificate.",
                        target=target_label,
                    )
                )
            if probe_res.alpn_protocol is None:
                findings.append(
                    Finding(
                        rule_id="TLS030",
                        severity="info",
                        message="Live endpoint did not negotiate ALPN (0x0010) for h2 or http/1.1.",
                        target=target_label,
                    )
                )

    return LiveCheckResult(
        host=host,
        port=port,
        resolved_ip=ip,
        tls_version=hs.tls_version or (probe_res.protocols_supported[0] if probe_res and probe_res.protocols_supported else None),
        cipher_name=hs.cipher_name,
        cipher_bits=hs.cipher_bits,
        verified=hs.verified,
        verify_error=hs.verify_error,
        cert=cert_info,
        findings=findings,
        probe=probe_res,
        pqc_readiness=pqc_readiness,
    )
