"""Offline TLS server configuration auditor (Nginx, Caddy, HAProxy, Apache httpd, Envoy)."""

from __future__ import annotations

import re
from pathlib import Path

from .rules import Finding

SUPPORTED_FORMATS = ("nginx", "caddy", "haproxy", "apache", "envoy")

WEAK_CIPHER_TOKEN_RE = re.compile(
    r"(?:^|[:,\s\"'+\-_])(RC4|3DES|DES-CBC3|DES-CBC|EXP|EXPORT|NULL|aNULL|eNULL|MD5|ADH|AECDH|IDEA|SEED)(?:$|[:,\s\"'+\-_])",
    re.IGNORECASE,
)

HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
MIN_HSTS_SECONDS = 15768000  # 182.5 days (~6 months)


def detect_config_format(text: str, filename: str = "") -> str:
    """Auto-detect TLS server configuration format."""
    lower_name = filename.lower()
    if "caddy" in lower_name:
        return "caddy"
    if "haproxy" in lower_name:
        return "haproxy"
    if "envoy" in lower_name or lower_name.endswith((".yaml", ".yml")):
        if "transport_socket" in text or "common_tls_context" in text or "tls_params" in text:
            return "envoy"
    if "nginx" in lower_name or re.search(r"^\s*(ssl_protocols|ssl_ciphers|proxy_ssl_verify|server\s*\{)", text, re.M):
        return "nginx"
    if re.search(r"^\s*(SSLProtocol|SSLCipherSuite|SSLProxyVerify|SSLCompression)\b", text, re.M | re.I):
        return "apache"
    if re.search(r"^\s*(frontend|backend|listen|global)\b", text, re.M) and ("bind " in text or "ssl-default-bind" in text):
        return "haproxy"
    if re.search(r"\b(reverse_proxy|tls_insecure_skip_verify|protocols\s+tls1\.)", text):
        return "caddy"
    if "transport_socket" in text or "common_tls_context" in text:
        return "envoy"
    return "nginx"


def _strip_comment(line: str) -> str:
    in_quote: str | None = None
    for idx, ch in enumerate(line):
        if ch in ("'", '"') and (idx == 0 or line[idx - 1] != "\\"):
            if in_quote == ch:
                in_quote = None
            elif in_quote is None:
                in_quote = ch
        elif ch == "#" and in_quote is None:
            return line[:idx]
    return line


def _has_weak_cipher(cipher_spec: str) -> list[str]:
    """Return weak cipher tokens that are enabled (not prefixed with ! or -)."""
    found: list[str] = []
    for raw_tok in re.split(r"[\s,;\"']+", cipher_spec):
        for sub in raw_tok.split(":"):
            tok = sub.strip()
            if not tok or tok.startswith(("!", "-")):
                continue
            m = WEAK_CIPHER_TOKEN_RE.search(tok)
            if m:
                val = m.group(1).upper()
                if val not in found:
                    found.append(val)
    return found


def audit_tls_config(text: str, target: str, *, fmt: str | None = None) -> tuple[str, list[Finding]]:
    """Audit a server TLS config text and return (detected_format, findings)."""
    detected = fmt if fmt in SUPPORTED_FORMATS else detect_config_format(text, target)
    findings: list[Finding] = []
    lines = text.splitlines()

    has_tls_section = False
    has_hsts = False
    hsts_short_line: tuple[int, int] | None = None

    for lineno, raw_line in enumerate(lines, start=1):
        line = _strip_comment(raw_line).strip()
        if not line:
            continue

        if re.search(r"strict-transport-security", line, re.I):
            has_hsts = True
            m = HSTS_MAX_AGE_RE.search(line)
            if m:
                age = int(m.group(1))
                if age < MIN_HSTS_SECONDS:
                    hsts_short_line = (lineno, age)

        if detected == "nginx":
            if re.search(r"\b(ssl_certificate|listen\s+[^;]*\bssl\b|ssl_protocols)\b", line):
                has_tls_section = True
            m_proto = re.search(r"\bssl_protocols\s+([^;]+)", line, re.I)
            if m_proto:
                protos = m_proto.group(1).split()
                bad = [p for p in protos if p.upper() in ("SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1")]
                if bad:
                    findings.append(
                        Finding(
                            rule_id="TLS014",
                            severity="error",
                            message=f"Nginx enables deprecated TLS protocol(s): {', '.join(bad)}.",
                            target=target,
                            line=lineno,
                            evidence={"protocols": bad},
                        )
                    )
            m_ciph = re.search(r"\bssl_ciphers\s+([^;]+)", line, re.I)
            if m_ciph:
                weak = _has_weak_cipher(m_ciph.group(1))
                if weak:
                    findings.append(
                        Finding(
                            rule_id="TLS015",
                            severity="error",
                            message=f"Nginx ssl_ciphers permits weak cipher(s): {', '.join(weak)}.",
                            target=target,
                            line=lineno,
                            evidence={"weak_ciphers": weak},
                        )
                    )
            if re.search(r"\bproxy_ssl_verify\s+off\b", line, re.I):
                findings.append(
                    Finding(
                        rule_id="TLS019",
                        severity="error",
                        message="Nginx disables upstream TLS verification ('proxy_ssl_verify off').",
                        target=target,
                        line=lineno,
                    )
                )
            if re.search(r"\bssl_verify_client\s+optional_no_ca\b", line, re.I):
                findings.append(
                    Finding(
                        rule_id="TLS020",
                        severity="error",
                        message="Nginx mTLS uses 'ssl_verify_client optional_no_ca' (accepts unverified client certs).",
                        target=target,
                        line=lineno,
                    )
                )

        elif detected == "apache":
            if re.search(r"\b(SSLEngine\s+on|SSLCertificateFile|SSLProtocol)\b", line, re.I):
                has_tls_section = True
            m_proto = re.match(r"SSLProtocol\s+(.+)", line, re.I)
            if m_proto:
                tokens = m_proto.group(1).split()
                bad = []
                for tok in tokens:
                    if tok.startswith("-"):
                        continue
                    norm = tok.lstrip("+").upper()
                    if norm in ("SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"):
                        bad.append(tok)
                if bad:
                    findings.append(
                        Finding(
                            rule_id="TLS014",
                            severity="error",
                            message=f"Apache SSLProtocol enables deprecated protocol(s): {', '.join(bad)}.",
                            target=target,
                            line=lineno,
                            evidence={"protocols": bad},
                        )
                    )
            m_ciph = re.match(r"SSLCipherSuite\s+(.+)", line, re.I)
            if m_ciph:
                weak = _has_weak_cipher(m_ciph.group(1))
                if weak:
                    findings.append(
                        Finding(
                            rule_id="TLS015",
                            severity="error",
                            message=f"Apache SSLCipherSuite permits weak cipher(s): {', '.join(weak)}.",
                            target=target,
                            line=lineno,
                            evidence={"weak_ciphers": weak},
                        )
                    )
            if re.match(r"SSLProxyVerify\s+none\b", line, re.I) or re.match(r"SSLProxyCheckPeer(?:CN|Name)\s+off\b", line, re.I):
                findings.append(
                    Finding(
                        rule_id="TLS019",
                        severity="error",
                        message=f"Apache disables upstream TLS verification ('{line}').",
                        target=target,
                        line=lineno,
                    )
                )
            if re.match(r"SSLVerifyClient\s+optional_no_ca\b", line, re.I):
                findings.append(
                    Finding(
                        rule_id="TLS020",
                        severity="error",
                        message="Apache mTLS uses 'SSLVerifyClient optional_no_ca'.",
                        target=target,
                        line=lineno,
                    )
                )
            if re.match(r"SSLCompression\s+on\b", line, re.I):
                findings.append(
                    Finding(
                        rule_id="TLS021",
                        severity="error",
                        message="Apache enables TLS compression ('SSLCompression on', CRIME risk).",
                        target=target,
                        line=lineno,
                    )
                )

        elif detected == "caddy":
            if re.search(r"\b(tls\b|https://|reverse_proxy\b)", line):
                has_tls_section = True
            m_proto = re.match(r"protocols\s+(.+)", line)
            if m_proto:
                bad = [p for p in m_proto.group(1).split() if p.lower() in ("tls1.0", "tls1.1", "ssl3.0")]
                if bad:
                    findings.append(
                        Finding(
                            rule_id="TLS014",
                            severity="error",
                            message=f"Caddy enables deprecated TLS protocol(s): {', '.join(bad)}.",
                            target=target,
                            line=lineno,
                            evidence={"protocols": bad},
                        )
                    )
            m_ciph = re.match(r"ciphers\s+(.+)", line)
            if m_ciph:
                weak = _has_weak_cipher(m_ciph.group(1))
                if weak:
                    findings.append(
                        Finding(
                            rule_id="TLS015",
                            severity="error",
                            message=f"Caddy permits weak cipher(s): {', '.join(weak)}.",
                            target=target,
                            line=lineno,
                            evidence={"weak_ciphers": weak},
                        )
                    )
            if re.search(r"\btls_insecure_skip_verify\b", line):
                findings.append(
                    Finding(
                        rule_id="TLS019",
                        severity="error",
                        message="Caddy disables upstream TLS verification ('tls_insecure_skip_verify').",
                        target=target,
                        line=lineno,
                    )
                )

        elif detected == "haproxy":
            if re.search(r"\b(ssl\b|ssl-default-bind|crt\s)", line):
                has_tls_section = True
            m_min = re.search(r"ssl-min-ver\s+(SSLv3|TLSv1\.0|TLSv1\.1)\b", line, re.I)
            if m_min:
                findings.append(
                    Finding(
                        rule_id="TLS014",
                        severity="error",
                        message=f"HAProxy allows deprecated protocol via 'ssl-min-ver {m_min.group(1)}'.",
                        target=target,
                        line=lineno,
                    )
                )
            m_force = re.search(r"\bforce-(sslv3|tlsv10|tlsv11)\b", line, re.I)
            if m_force:
                findings.append(
                    Finding(
                        rule_id="TLS014",
                        severity="error",
                        message=f"HAProxy forces deprecated protocol '{m_force.group(0)}'.",
                        target=target,
                        line=lineno,
                    )
                )
            m_ciph = re.search(r"(?:ssl-default-bind-ciphers|ciphers)\s+(\S+)", line)
            if m_ciph:
                weak = _has_weak_cipher(m_ciph.group(1))
                if weak:
                    findings.append(
                        Finding(
                            rule_id="TLS015",
                            severity="error",
                            message=f"HAProxy permits weak cipher(s): {', '.join(weak)}.",
                            target=target,
                            line=lineno,
                            evidence={"weak_ciphers": weak},
                        )
                    )
            if re.match(r"server\s+", line) and re.search(r"\bssl\b", line) and re.search(r"\bverify\s+none\b", line):
                findings.append(
                    Finding(
                        rule_id="TLS019",
                        severity="error",
                        message="HAProxy backend server disables upstream TLS verification ('verify none').",
                        target=target,
                        line=lineno,
                    )
                )
            if re.match(r"bind\s+", line) and "ca-file" in line and re.search(r"\bverify\s+none\b", line):
                findings.append(
                    Finding(
                        rule_id="TLS020",
                        severity="error",
                        message="HAProxy bind sets ca-file for mTLS but disables client verification ('verify none').",
                        target=target,
                        line=lineno,
                    )
                )

        elif detected == "envoy":
            if "common_tls_context" in line or "tls_params" in line or "transport_socket" in line:
                has_tls_section = True
            m_min = re.search(r"tls_minimum_protocol_version\s*:\s*['\"]?(TLSv1_0|TLSv1_1)['\"]?", line)
            if m_min:
                findings.append(
                    Finding(
                        rule_id="TLS014",
                        severity="error",
                        message=f"Envoy sets deprecated tls_minimum_protocol_version: {m_min.group(1)}.",
                        target=target,
                        line=lineno,
                    )
                )
            if "cipher_suites" in line or line.startswith("- "):
                weak = _has_weak_cipher(line)
                if weak:
                    findings.append(
                        Finding(
                            rule_id="TLS015",
                            severity="error",
                            message=f"Envoy permits weak cipher(s): {', '.join(weak)}.",
                            target=target,
                            line=lineno,
                            evidence={"weak_ciphers": weak},
                        )
                    )
            if re.search(r"trust_chain_verification\s*:\s*ACCEPT_UNTRUSTED", line):
                findings.append(
                    Finding(
                        rule_id="TLS019",
                        severity="error",
                        message="Envoy disables certificate trust verification ('ACCEPT_UNTRUSTED').",
                        target=target,
                        line=lineno,
                    )
                )
            if re.search(r"require_client_certificate\s*:\s*false\b", line, re.I):
                findings.append(
                    Finding(
                        rule_id="TLS020",
                        severity="error",
                        message="Envoy explicitly sets 'require_client_certificate: false'.",
                        target=target,
                        line=lineno,
                    )
                )

    if has_tls_section:
        if not has_hsts:
            findings.append(
                Finding(
                    rule_id="TLS018",
                    severity="warning",
                    message=f"No Strict-Transport-Security (HSTS) header configured in {detected} TLS config.",
                    target=target,
                )
            )
        elif hsts_short_line is not None:
            lineno, age = hsts_short_line
            findings.append(
                Finding(
                    rule_id="TLS018",
                    severity="warning",
                    message=f"HSTS max-age={age} is below recommended minimum of {MIN_HSTS_SECONDS} seconds (6 months).",
                    target=target,
                    line=lineno,
                    evidence={"max_age": age, "recommended_min": MIN_HSTS_SECONDS},
                )
            )

    return detected, findings


def audit_tls_config_file(path: Path, *, fmt: str | None = None) -> tuple[str, list[Finding]]:
    return audit_tls_config(path.read_text(encoding="utf-8", errors="replace"), str(path), fmt=fmt)
