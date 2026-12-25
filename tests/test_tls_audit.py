"""Comprehensive unit tests for remmap-tls-audit."""

from __future__ import annotations

import base64
import datetime as dt
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from remmap_tls_audit.cli import main as cli_main
from remmap_tls_audit.config_audit import audit_tls_config
from remmap_tls_audit.live import SSRFError, parse_target, validate_public_host
from remmap_tls_audit.mcp_server import handle_rpc_message
from remmap_tls_audit.report import format_json, format_sarif, format_text
from remmap_tls_audit.rules import RULES
from remmap_tls_audit.x509 import (
    audit_certificate,
    audit_certificate_chain,
    load_certificates_from_bytes,
    parse_certificate_der,
)


# --- Minimal pure-Python ASN.1 DER encoder for deterministic X.509 test fixtures ---

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def _seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def _set(*items: bytes) -> bytes:
    return _tlv(0x31, b"".join(items))


def _int(n: int) -> bytes:
    if n == 0:
        return _tlv(0x02, b"\x00")
    raw = n.to_bytes((n.bit_length() + 8) // 8, "big")
    return _tlv(0x02, raw)


def _oid(dot: str) -> bytes:
    parts = [int(p) for p in dot.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunks = [p & 0x7F]
        p >>= 7
        while p:
            chunks.append((p & 0x7F) | 0x80)
            p >>= 7
        out.extend(reversed(chunks))
    return _tlv(0x06, bytes(out))


def _utf8(s: str) -> bytes:
    return _tlv(0x0C, s.encode("utf-8"))


def _utctime(d: dt.datetime) -> bytes:
    return _tlv(0x17, d.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def _bitstring(b: bytes) -> bytes:
    return _tlv(0x03, b"\x00" + b)


def _octet(b: bytes) -> bytes:
    return _tlv(0x04, b)


def _name(cn: str) -> bytes:
    return _seq(_set(_seq(_oid("2.5.4.3"), _utf8(cn))))


def _rsa_spki(bits: int = 2048) -> bytes:
    modulus = (1 << (bits - 1)) | 1
    pub_seq = _seq(_int(modulus), _int(65537))
    alg = _seq(_oid("1.2.840.113549.1.1.1"), _tlv(0x05, b""))
    return _seq(alg, _bitstring(pub_seq))


def _ec_spki(curve_oid: str) -> bytes:
    alg = _seq(_oid("1.2.840.10045.2.1"), _oid(curve_oid))
    return _seq(alg, _bitstring(b"\x04" + b"\x01" * 32))


def make_test_cert_der(
    *,
    version: int = 3,
    subject_cn: str = "api.example.com",
    issuer_cn: str = "Example Intermediate CA",
    sig_oid: str = "1.2.840.113549.1.1.11",  # sha256WithRSA
    not_before: dt.datetime | None = None,
    not_after: dt.datetime | None = None,
    rsa_bits: int | None = 2048,
    ec_curve_oid: str | None = None,
    is_ca: bool = False,
    san_dns: list[str] | None = None,
    ekus: list[str] | None = None,
    include_sct: bool = True,
) -> bytes:
    now = dt.datetime(2026, 12, 25, 12, 0, 0, tzinfo=dt.timezone.utc)
    nb = not_before or (now - dt.timedelta(days=10))
    na = not_after or (now + dt.timedelta(days=80))

    tbs_parts: list[bytes] = []
    if version > 1:
        tbs_parts.append(_tlv(0xA0, _int(version - 1)))
    tbs_parts.append(_int(0x123456789))
    alg = _seq(_oid(sig_oid), _tlv(0x05, b""))
    tbs_parts.append(alg)
    tbs_parts.append(_name(issuer_cn))
    tbs_parts.append(_seq(_utctime(nb), _utctime(na)))
    tbs_parts.append(_name(subject_cn))
    if ec_curve_oid:
        tbs_parts.append(_ec_spki(ec_curve_oid))
    else:
        tbs_parts.append(_rsa_spki(rsa_bits or 2048))

    if version == 3:
        exts: list[bytes] = []
        bc_val = _seq(_tlv(0x01, b"\xff" if is_ca else b"\x00"))
        exts.append(_seq(_oid("2.5.29.19"), _octet(bc_val)))
        if san_dns is not None:
            gns = [_tlv(0x82, d.encode("ascii")) for d in san_dns]
            exts.append(_seq(_oid("2.5.29.17"), _octet(_seq(*gns))))
        if ekus is not None:
            exts.append(_seq(_oid("2.5.29.37"), _octet(_seq(*[_oid(e) for e in ekus]))))
        if include_sct:
            exts.append(_seq(_oid("1.3.6.1.4.1.11129.2.4.2"), _octet(b"\x00\x02\x00\x00")))
        tbs_parts.append(_tlv(0xA3, _seq(*exts)))

    tbs = _seq(*tbs_parts)
    return _seq(tbs, alg, _bitstring(b"\xab" * 32))


def to_pem(der: bytes) -> bytes:
    b64 = base64.encodebytes(der).decode("ascii")
    return f"-----BEGIN CERTIFICATE-----\n{b64}-----END CERTIFICATE-----\n".encode("ascii")


class TestX509Audit(unittest.TestCase):
    NOW = dt.datetime(2026, 12, 25, 12, 0, 0, tzinfo=dt.timezone.utc)

    def test_healthy_modern_leaf_zero_findings(self) -> None:
        der = make_test_cert_der(
            san_dns=["api.example.com", "www.example.com"],
            ekus=["1.3.6.1.5.5.7.3.1"],  # serverAuth
            include_sct=True,
        )
        cert = parse_certificate_der(der)
        self.assertEqual(cert.version, 3)
        self.assertEqual(cert.key_type, "RSA")
        self.assertEqual(cert.key_bits, 2048)
        self.assertEqual(cert.san_dns, ["api.example.com", "www.example.com"])
        self.assertTrue(cert.has_sct)
        findings = audit_certificate(cert, "leaf.pem", now=self.NOW)
        self.assertEqual(findings, [])

    def test_expired_and_not_yet_valid_and_expiring_soon(self) -> None:
        expired = parse_certificate_der(
            make_test_cert_der(
                not_before=self.NOW - dt.timedelta(days=100),
                not_after=self.NOW - dt.timedelta(days=1),
                san_dns=["a.example.com"],
            )
        )
        ids = {f.rule_id for f in audit_certificate(expired, "exp.pem", now=self.NOW)}
        self.assertIn("TLS001", ids)

        soon = parse_certificate_der(
            make_test_cert_der(
                not_before=self.NOW - dt.timedelta(days=80),
                not_after=self.NOW + dt.timedelta(days=10),
                san_dns=["a.example.com"],
            )
        )
        ids_soon = {f.rule_id for f in audit_certificate(soon, "soon.pem", warn_days=30, now=self.NOW)}
        self.assertIn("TLS002", ids_soon)

        future = parse_certificate_der(
            make_test_cert_der(
                not_before=self.NOW + dt.timedelta(days=5),
                not_after=self.NOW + dt.timedelta(days=90),
                san_dns=["a.example.com"],
            )
        )
        ids_fut = {f.rule_id for f in audit_certificate(future, "fut.pem", now=self.NOW)}
        self.assertIn("TLS003", ids_fut)

    def test_excessive_lifetime_weak_sig_weak_keys(self) -> None:
        bad = parse_certificate_der(
            make_test_cert_der(
                sig_oid="1.2.840.113549.1.1.5",  # sha1WithRSA
                rsa_bits=1024,
                not_before=self.NOW - dt.timedelta(days=10),
                not_after=self.NOW + dt.timedelta(days=500),
                san_dns=["a.example.com"],
            )
        )
        ids = {f.rule_id for f in audit_certificate(bad, "bad.pem", now=self.NOW)}
        self.assertTrue({"TLS004", "TLS005", "TLS006"}.issubset(ids))

        weak_ec = parse_certificate_der(
            make_test_cert_der(
                ec_curve_oid="1.2.840.10045.3.1.1",  # prime192v1
                san_dns=["a.example.com"],
            )
        )
        ids_ec = {f.rule_id for f in audit_certificate(weak_ec, "ec.pem", now=self.NOW)}
        self.assertIn("TLS006", ids_ec)

    def test_san_ca_self_signed_eku_sct_v1(self) -> None:
        cert = parse_certificate_der(
            make_test_cert_der(
                subject_cn="self.example.com",
                issuer_cn="self.example.com",
                is_ca=True,
                san_dns=None,
                ekus=["1.3.6.1.5.5.7.3.3"],  # codeSigning only
                include_sct=False,
            )
        )
        ids = {f.rule_id for f in audit_certificate(cert, "badleaf.pem", require_mtls=True, now=self.NOW)}
        self.assertTrue({"TLS007", "TLS009", "TLS010", "TLS011"}.issubset(ids))

        wild = parse_certificate_der(make_test_cert_der(san_dns=["*", "*.com"]))
        ids_w = {f.rule_id for f in audit_certificate(wild, "wild.pem", now=self.NOW)}
        self.assertIn("TLS008", ids_w)

        v1 = parse_certificate_der(make_test_cert_der(version=1))
        ids_v1 = {f.rule_id for f in audit_certificate(v1, "v1.pem", now=self.NOW)}
        self.assertIn("TLS022", ids_v1)

        no_sct = parse_certificate_der(make_test_cert_der(san_dns=["ok.example.com"], include_sct=False))
        ids_sct = {f.rule_id for f in audit_certificate(no_sct, "nosct.pem", now=self.NOW)}
        self.assertIn("TLS012", ids_sct)

    def test_chain_order_and_pinning(self) -> None:
        leaf_der = make_test_cert_der(
            subject_cn="api.example.com",
            issuer_cn="Inter CA",
            san_dns=["api.example.com"],
            ekus=["1.3.6.1.5.5.7.3.1"],
        )
        inter_der = make_test_cert_der(
            subject_cn="Inter CA",
            issuer_cn="Root CA",
            is_ca=True,
            san_dns=None,
        )
        wrong_inter_der = make_test_cert_der(
            subject_cn="Other CA",
            issuer_cn="Root CA",
            is_ca=True,
            san_dns=None,
        )
        good_bundle = to_pem(leaf_der) + to_pem(inter_der)
        certs_good = load_certificates_from_bytes(good_bundle)
        self.assertEqual(len(certs_good), 2)
        self.assertEqual(audit_certificate_chain(certs_good, "fullchain.pem", now=self.NOW), [])

        bad_bundle = to_pem(leaf_der) + to_pem(wrong_inter_der)
        certs_bad = load_certificates_from_bytes(bad_bundle)
        ids_bad = {f.rule_id for f in audit_certificate_chain(certs_bad, "badchain.pem", now=self.NOW)}
        self.assertIn("TLS013", ids_bad)

        # Pinning match & mismatch
        leaf = certs_good[0]
        self.assertEqual(
            audit_certificate(leaf, "leaf.pem", expected_pin_sha256=leaf.sha256_fingerprint, expected_spki_pin=leaf.spki_sha256_pin, now=self.NOW),
            [],
        )
        ids_pin = {
            f.rule_id
            for f in audit_certificate(leaf, "leaf.pem", expected_pin_sha256="0" * 64, expected_spki_pin="AAAA", now=self.NOW)
        }
        self.assertIn("TLS017", ids_pin)


class TestSSRFProtection(unittest.TestCase):
    def test_blocks_private_loopback_tailscale_and_local(self) -> None:
        blocked = [
            "localhost",
            "127.0.0.1",
            "::1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.35.49",  # Tailscale CGNAT
            "mybox.local",
            "mac-mini.tail1234.ts.net",
            "service.internal",
        ]
        for host in blocked:
            with self.subTest(host=host):
                with self.assertRaises(SSRFError):
                    validate_public_host(host)

    def test_parse_target_variants(self) -> None:
        self.assertEqual(parse_target("remmap.com"), ("remmap.com", 443))
        self.assertEqual(parse_target("remmap.com:8443"), ("remmap.com", 8443))
        self.assertEqual(parse_target("https://remmap.com/tools"), ("remmap.com", 443))
        self.assertEqual(parse_target("https://remmap.com:9443/api"), ("remmap.com", 9443))


class TestConfigAudit(unittest.TestCase):
    def test_nginx_hardened_vs_vulnerable(self) -> None:
        good = """
        server {
            listen 443 ssl;
            ssl_protocols TLSv1.2 TLSv1.3;
            ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:!RC4:!3DES;
            add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
            proxy_ssl_verify on;
        }
        """
        fmt, findings = audit_tls_config(good, "nginx.conf")
        self.assertEqual(fmt, "nginx")
        self.assertEqual(findings, [])

        bad = """
        server {
            listen 443 ssl;
            ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
            ssl_ciphers ALL:RC4:3DES;
            ssl_verify_client optional_no_ca;
            proxy_ssl_verify off;
        }
        """
        _, bad_f = audit_tls_config(bad, "bad-nginx.conf")
        ids = {f.rule_id for f in bad_f}
        self.assertEqual(ids, {"TLS014", "TLS015", "TLS018", "TLS019", "TLS020"})

    def test_caddy_haproxy_apache_envoy(self) -> None:
        caddy_bad = """
        example.com {
            tls {
                protocols tls1.0 tls1.2
                ciphers TLS_RSA_WITH_3DES_EDE_CBC_SHA
            }
            reverse_proxy https://backend {
                transport http {
                    tls_insecure_skip_verify
                }
            }
        }
        """
        fmt, cf = audit_tls_config(caddy_bad, "Caddyfile")
        self.assertEqual(fmt, "caddy")
        self.assertTrue({"TLS014", "TLS015", "TLS018", "TLS019"}.issubset({f.rule_id for f in cf}))

        hap_bad = """
        frontend https_in
            bind *:443 ssl crt /etc/ssl/site.pem ca-file /etc/ssl/ca.pem verify none ssl-min-ver TLSv1.1
            ssl-default-bind-ciphers DEFAULT:RC4
        backend app
            server s1 10.0.0.2:443 ssl verify none
        """
        fmt_h, hf = audit_tls_config(hap_bad, "haproxy.cfg")
        self.assertEqual(fmt_h, "haproxy")
        self.assertTrue({"TLS014", "TLS015", "TLS018", "TLS019", "TLS020"}.issubset({f.rule_id for f in hf}))

        apache_bad = """
        SSLEngine on
        SSLProtocol all -SSLv3 +TLSv1
        SSLCipherSuite HIGH:RC4:MD5
        SSLCompression on
        SSLProxyVerify none
        SSLVerifyClient optional_no_ca
        Header always set Strict-Transport-Security "max-age=3600"
        """
        fmt_a, af = audit_tls_config(apache_bad, "httpd-ssl.conf")
        self.assertEqual(fmt_a, "apache")
        self.assertTrue({"TLS014", "TLS015", "TLS018", "TLS019", "TLS020", "TLS021"}.issubset({f.rule_id for f in af}))

        envoy_bad = """
        transport_socket:
          name: envoy.transport_sockets.tls
          typed_config:
            require_client_certificate: false
            common_tls_context:
              tls_params:
                tls_minimum_protocol_version: TLSv1_1
                cipher_suites:
                  - ECDHE-RSA-RC4-SHA
              validation_context:
                trust_chain_verification: ACCEPT_UNTRUSTED
        """
        fmt_e, ef = audit_tls_config(envoy_bad, "envoy.yaml")
        self.assertEqual(fmt_e, "envoy")
        self.assertTrue({"TLS014", "TLS015", "TLS018", "TLS019", "TLS020"}.issubset({f.rule_id for f in ef}))


class TestCLIAndMCP(unittest.TestCase):
    def test_sarif_and_json_and_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_cfg = Path(tmp) / "bad.conf"
            bad_cfg.write_text("server { listen 443 ssl; ssl_protocols TLSv1; }\n", encoding="utf-8")
            sarif_out = Path(tmp) / "out.sarif"
            rc = cli_main(["config", str(bad_cfg), "--format", "sarif", "--output", str(sarif_out), "--fail-on", "error"])
            self.assertEqual(rc, 1)
            sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "remmap-tls-audit")
            self.assertTrue(len(sarif["runs"][0]["results"]) >= 1)

            rc_never = cli_main(["config", str(bad_cfg), "--format", "json", "--fail-on", "never"])
            self.assertEqual(rc_never, 0)

    def test_mcp_server_rpc(self) -> None:
        init_resp = handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertIsNotNone(init_resp)
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "remmap-tls-audit")

        list_resp = handle_rpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert list_resp is not None
        names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertEqual(names, {"check_endpoint", "audit_cert", "audit_tls_config", "list_rules"})

        call_resp = handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "audit_tls_config", "arguments": {"config": "server { listen 443 ssl; ssl_protocols TLSv1; }"}},
            }
        )
        assert call_resp is not None
        payload = json.loads(call_resp["result"]["content"][0]["text"])
        self.assertTrue(any(f["rule_id"] == "TLS014" for f in payload["findings"]))


if __name__ == "__main__":
    unittest.main()
