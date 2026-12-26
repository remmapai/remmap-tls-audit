"""Offline and mocked-socket tests for v0.2.0 TLS wire probing, PQC checks, baselines, and HTML/CSV reports."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path
from typing import Any

from remmap_tls_audit.baseline import (
    build_baseline,
    diff_baseline,
    load_baseline,
    load_hosts_file,
    save_baseline,
)
from remmap_tls_audit.cli import main as cli_main
from remmap_tls_audit.live import (
    SSRFError,
    SSLHandshakeInfo,
    check_live_endpoint,
    resolve_host,
)
from remmap_tls_audit.mcp_server import handle_rpc_message
from remmap_tls_audit.pqc import (
    evaluate_cert_pqc,
    evaluate_config_pqc,
    evaluate_live_pqc,
)
from remmap_tls_audit.report import format_csv, format_html, format_json
from remmap_tls_audit.rules import RULES, Finding
from remmap_tls_audit.tls_probe import (
    EXT_ALPN,
    EXT_KEY_SHARE,
    EXT_SCT,
    EXT_STATUS_REQUEST,
    EXT_SUPPORTED_GROUPS,
    EXT_SUPPORTED_VERSIONS,
    GROUP_SECP256R1_MLKEM768,
    GROUP_X25519,
    GROUP_X25519_KYBER768_DRAFT00,
    GROUP_X25519_MLKEM768,
    HRR_MAGIC_RANDOM,
    HS_CERTIFICATE_STATUS,
    HS_SERVER_HELLO,
    RECORD_ALERT,
    RECORD_HANDSHAKE,
    VER_SSLV3,
    VER_TLS10,
    VER_TLS11,
    VER_TLS12,
    VER_TLS13,
    build_client_hello,
    parse_server_hello_records,
    probe_endpoint,
)
from remmap_tls_audit.x509 import parse_certificate_der

import sys
from pathlib import Path as _Path
if str(_Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(_Path(__file__).resolve().parent))
from test_tls_audit import _bitstring, _int, _name, _octet, _oid, _seq, _tlv, _utctime, make_test_cert_der, to_pem


# --- Helper builders for deterministic TLS server wire responses ---

def _ext(ext_type: int, data: bytes) -> bytes:
    return struct.pack(">HH", ext_type, len(data)) + data


def build_server_hello_record(
    *,
    legacy_version: int = VER_TLS12,
    cipher_suite: int = 0x1301,
    supported_version: int | None = None,
    key_share_group: int | None = None,
    is_hrr: bool = False,
    ocsp_ext: bool = False,
    cert_status_msg: bool = False,
    sct_count: int = 0,
    alpn: str | None = None,
) -> bytes:
    rand = HRR_MAGIC_RANDOM if is_hrr else (b"\x42" * 32)
    body = bytearray()
    body += struct.pack(">H", legacy_version)
    body += rand
    body += b"\x00"  # session_id_len = 0
    body += struct.pack(">HB", cipher_suite, 0)

    exts = bytearray()
    if supported_version is not None:
        exts += _ext(EXT_SUPPORTED_VERSIONS, struct.pack(">H", supported_version))
    if key_share_group is not None:
        if is_hrr:
            exts += _ext(EXT_KEY_SHARE, struct.pack(">H", key_share_group))
        else:
            exts += _ext(EXT_KEY_SHARE, struct.pack(">HH", key_share_group, 32) + b"\xaa" * 32)
    if ocsp_ext:
        exts += _ext(EXT_STATUS_REQUEST, b"")
    if sct_count > 0:
        entries = b"".join(struct.pack(">H", 4) + b"\x00\x01\x02\x03" for _ in range(sct_count))
        exts += _ext(EXT_SCT, struct.pack(">H", len(entries)) + entries)
    if alpn:
        pb = alpn.encode("ascii")
        item = struct.pack(">B", len(pb)) + pb
        exts += _ext(EXT_ALPN, struct.pack(">H", len(item)) + item)

    if exts:
        body += struct.pack(">H", len(exts)) + exts

    hs = struct.pack(">B", HS_SERVER_HELLO) + len(body).to_bytes(3, "big") + bytes(body)
    if cert_status_msg:
        cs_body = b"\x01\x00\x00\x02\x30\x00"
        hs += struct.pack(">B", HS_CERTIFICATE_STATUS) + len(cs_body).to_bytes(3, "big") + cs_body
    return struct.pack(">BHH", RECORD_HANDSHAKE, VER_TLS12, len(hs)) + hs


def build_alert_record(level: int = 2, description: int = 40) -> bytes:
    return struct.pack(">BHHBB", RECORD_ALERT, VER_TLS12, 2, level, description)


def _parse_client_hello_summary(ch: bytes) -> dict[str, Any]:
    """Minimal ClientHello parser for mock TLS servers in tests."""
    # record(5) + hs(4)
    body = ch[9:]
    client_ver = struct.unpack(">H", body[0:2])[0]
    pos = 2 + 32
    sid_len = body[pos]
    pos += 1 + sid_len
    suites_len = struct.unpack(">H", body[pos : pos + 2])[0]
    pos += 2
    suites = [struct.unpack(">H", body[pos + i : pos + i + 2])[0] for i in range(0, suites_len, 2)]
    pos += suites_len
    comp_len = body[pos]
    pos += 1 + comp_len

    versions: list[int] = []
    groups: list[int] = []
    key_shares: dict[int, int] = {}
    if pos + 2 <= len(body):
        exts_len = struct.unpack(">H", body[pos : pos + 2])[0]
        pos += 2
        end = pos + exts_len
        while pos + 4 <= end:
            etype, elen = struct.unpack(">HH", body[pos : pos + 4])
            pos += 4
            edata = body[pos : pos + elen]
            pos += elen
            if etype == EXT_SUPPORTED_VERSIONS and len(edata) >= 3:
                vlen = edata[0]
                versions = [struct.unpack(">H", edata[1 + i : 1 + i + 2])[0] for i in range(0, vlen, 2)]
            elif etype == EXT_SUPPORTED_GROUPS and len(edata) >= 4:
                glen = struct.unpack(">H", edata[0:2])[0]
                groups = [struct.unpack(">H", edata[2 + i : 2 + i + 2])[0] for i in range(0, glen, 2)]
            elif etype == EXT_KEY_SHARE and len(edata) >= 2:
                klen = struct.unpack(">H", edata[0:2])[0]
                kp = 2
                while kp + 4 <= 2 + klen:
                    grp, dlen = struct.unpack(">HH", edata[kp : kp + 4])
                    key_shares[grp] = dlen
                    kp += 4 + dlen

    return {
        "client_ver": client_ver,
        "suites": suites,
        "versions": versions,
        "groups": groups,
        "key_shares": key_shares,
    }


class MockSocket:
    def __init__(self, responder: Any) -> None:
        self._responder = responder
        self._resp = b""
        self._pos = 0

    def __enter__(self) -> "MockSocket":
        return self

    def __exit__(self, *args: Any) -> None:
        return None

    def settimeout(self, _t: float) -> None:
        return None

    def sendall(self, data: bytes) -> None:
        self._resp = self._responder(data)
        self._pos = 0

    def recv(self, n: int) -> bytes:
        if self._pos >= len(self._resp):
            return b""
        chunk = self._resp[self._pos : self._pos + n]
        self._pos += len(chunk)
        return chunk


def make_pqc_cert_der(mldsa_oid: str = "2.16.840.1.101.3.4.3.18") -> bytes:
    """Build a minimal X.509 v3 certificate signed with NIST FIPS 204 ML-DSA-65."""
    now = dt.datetime(2026, 12, 25, 12, 0, 0, tzinfo=dt.timezone.utc)
    alg = _seq(_oid(mldsa_oid))
    spki = _seq(alg, _bitstring(b"\x11" * 64))
    exts = [
        _seq(_oid("2.5.29.19"), _octet(_seq(_tlv(0x01, b"\x00")))),
        _seq(_oid("2.5.29.17"), _octet(_seq(_tlv(0x82, b"pqc.example.com")))),
        _seq(_oid("2.5.29.37"), _octet(_seq(_oid("1.3.6.1.5.5.7.3.1")))),
        _seq(_oid("1.3.6.1.4.1.11129.2.4.2"), _octet(b"\x00\x02\x00\x00")),
    ]
    tbs = _seq(
        _tlv(0xA0, _int(2)),
        _int(999),
        alg,
        _name("PQC Root CA"),
        _seq(_utctime(now - dt.timedelta(days=5)), _utctime(now + dt.timedelta(days=90))),
        _name("pqc.example.com"),
        spki,
        _tlv(0xA3, _seq(*exts)),
    )
    return _seq(tbs, alg, _bitstring(b"\x22" * 64))


class TestRawTLSWireAndProbing(unittest.TestCase):
    def test_client_hello_pqc_key_share_lengths(self) -> None:
        ch = build_client_hello(
            server_name="pqc.example.com",
            record_version=VER_TLS10,
            client_version=VER_TLS12,
            cipher_suites=[0x1301, 0x1302],
            supported_versions=[VER_TLS13],
            supported_groups=[
                GROUP_X25519_MLKEM768,
                GROUP_SECP256R1_MLKEM768,
                GROUP_X25519_KYBER768_DRAFT00,
                GROUP_X25519,
            ],
            key_share_groups=[
                GROUP_X25519_MLKEM768,
                GROUP_SECP256R1_MLKEM768,
                GROUP_X25519_KYBER768_DRAFT00,
                GROUP_X25519,
            ],
            request_ocsp=True,
            request_sct=True,
            alpn_protocols=["h2", "http/1.1"],
        )
        parsed = _parse_client_hello_summary(ch)
        self.assertEqual(parsed["versions"], [VER_TLS13])
        self.assertEqual(parsed["key_shares"][GROUP_X25519_MLKEM768], 1216)
        self.assertEqual(parsed["key_shares"][GROUP_SECP256R1_MLKEM768], 1249)
        self.assertEqual(parsed["key_shares"][GROUP_X25519_KYBER768_DRAFT00], 1216)
        self.assertEqual(parsed["key_shares"][GROUP_X25519], 32)

    def test_parse_server_hello_hrr_alert_and_extensions(self) -> None:
        sh_bytes = build_server_hello_record(
            legacy_version=VER_TLS12,
            cipher_suite=0x1301,
            supported_version=VER_TLS13,
            key_share_group=GROUP_X25519_MLKEM768,
            ocsp_ext=True,
            sct_count=2,
            alpn="h2",
        )
        parsed = parse_server_hello_records(sh_bytes)
        self.assertTrue(parsed.accepted)
        self.assertFalse(parsed.is_hello_retry_request)
        self.assertEqual(parsed.negotiated_version, VER_TLS13)
        self.assertEqual(parsed.negotiated_version_name, "TLSv1.3")
        self.assertEqual(parsed.key_share_group, GROUP_X25519_MLKEM768)
        self.assertEqual(parsed.key_share_group_name, "X25519MLKEM768")
        self.assertTrue(parsed.ocsp_stapled)
        self.assertTrue(parsed.sct_extension_present)
        self.assertEqual(parsed.sct_count, 2)
        self.assertEqual(parsed.alpn_protocol, "h2")

        hrr_bytes = build_server_hello_record(
            legacy_version=VER_TLS12,
            cipher_suite=0x1302,
            supported_version=VER_TLS13,
            key_share_group=GROUP_SECP256R1_MLKEM768,
            is_hrr=True,
        )
        hrr = parse_server_hello_records(hrr_bytes)
        self.assertTrue(hrr.accepted)
        self.assertTrue(hrr.is_hello_retry_request)
        self.assertEqual(hrr.key_share_group, GROUP_SECP256R1_MLKEM768)
        self.assertEqual(hrr.key_share_group_name, "SecP256r1MLKEM768")

        alert = parse_server_hello_records(build_alert_record(2, 70))
        self.assertFalse(alert.accepted)
        self.assertEqual(alert.alert_level, 2)
        self.assertEqual(alert.alert_description, 70)

        # CertificateStatus handshake message confirms OCSP stapling even without empty SH ext
        cs_rec = build_server_hello_record(legacy_version=VER_TLS12, cipher_suite=0xC02F, cert_status_msg=True)
        cs_parsed = parse_server_hello_records(cs_rec)
        self.assertTrue(cs_parsed.accepted)
        self.assertTrue(cs_parsed.ocsp_stapled)

    def test_multi_protocol_and_weak_cipher_detection_via_mock_socket(self) -> None:
        # Simulate a legacy server accepting SSLv3, TLS 1.0, TLS 1.1, TLS 1.2 + RC4, 3DES, STATIC_RSA
        def legacy_server(ch: bytes) -> bytes:
            info = _parse_client_hello_summary(ch)
            vers = info["versions"] or [info["client_ver"]]
            if VER_TLS13 in vers:
                return build_alert_record(2, 70)
            if VER_SSLV3 in vers:
                return build_server_hello_record(legacy_version=VER_SSLV3, cipher_suite=0x002F)
            if VER_TLS10 in vers:
                return build_server_hello_record(legacy_version=VER_TLS10, cipher_suite=0x002F)
            if VER_TLS11 in vers:
                return build_server_hello_record(legacy_version=VER_TLS11, cipher_suite=0x002F)
            # TLS 1.2 probes
            for bad_c in (0x0005, 0x000A, 0x009C):
                if bad_c in info["suites"]:
                    return build_server_hello_record(legacy_version=VER_TLS12, cipher_suite=bad_c)
            if 0xC02F in info["suites"]:
                return build_server_hello_record(legacy_version=VER_TLS12, cipher_suite=0xC02F)
            return build_alert_record(2, 40)

        probe = probe_endpoint(
            "93.184.216.34",
            443,
            "legacy.example.com",
            socket_factory=lambda _addr, _t: MockSocket(legacy_server),
        )
        self.assertEqual(set(probe.protocols_supported), {"TLSv1.2", "TLSv1.1", "TLSv1.0", "SSLv3"})
        classes = {w.cipher_class for w in probe.weak_ciphers}
        self.assertTrue({"RC4", "3DES", "STATIC_RSA"}.issubset(classes))
        self.assertEqual(probe.pqc_kex_status, "classical-only")
        self.assertFalse(probe.ocsp_stapled)
        self.assertIsNone(probe.alpn_protocol)

    def test_pqc_hybrid_kex_modes_supported_hrr_draft_and_classical(self) -> None:
        # 1. Standardized X25519MLKEM768 (0x11ec) via ServerHello
        def pqc_std_server(ch: bytes) -> bytes:
            info = _parse_client_hello_summary(ch)
            if VER_TLS13 in info["versions"]:
                grp = GROUP_X25519_MLKEM768 if GROUP_X25519_MLKEM768 in info["groups"] else GROUP_X25519
                return build_server_hello_record(
                    legacy_version=VER_TLS12,
                    cipher_suite=0x1301,
                    supported_version=VER_TLS13,
                    key_share_group=grp,
                    ocsp_ext=True,
                    sct_count=2,
                    alpn="h2",
                )
            return build_alert_record(2, 70)

        p1 = probe_endpoint("93.184.216.34", 443, "pqc.example.com", socket_factory=lambda _a, _t: MockSocket(pqc_std_server))
        self.assertEqual(p1.pqc_kex_status, "supported")
        self.assertEqual(p1.pqc_negotiated_group, "X25519MLKEM768")
        self.assertEqual(p1.pqc_negotiated_group_id, "0x11ec")
        self.assertFalse(p1.pqc_via_hrr)
        self.assertTrue(p1.ocsp_stapled)
        self.assertTrue(p1.sct_tls_extension)
        self.assertEqual(p1.alpn_protocol, "h2")

        # 2. Standardized SecP256r1MLKEM768 (0x11eb) via HelloRetryRequest
        def pqc_hrr_server(ch: bytes) -> bytes:
            info = _parse_client_hello_summary(ch)
            if VER_TLS13 in info["versions"]:
                if GROUP_SECP256R1_MLKEM768 in info["groups"]:
                    return build_server_hello_record(
                        legacy_version=VER_TLS12,
                        cipher_suite=0x1302,
                        supported_version=VER_TLS13,
                        key_share_group=GROUP_SECP256R1_MLKEM768,
                        is_hrr=True,
                    )
                return build_server_hello_record(
                    legacy_version=VER_TLS12,
                    cipher_suite=0x1302,
                    supported_version=VER_TLS13,
                    key_share_group=GROUP_X25519,
                )
            return build_alert_record(2, 70)

        p2 = probe_endpoint("93.184.216.34", 443, "hrr.example.com", socket_factory=lambda _a, _t: MockSocket(pqc_hrr_server))
        self.assertEqual(p2.pqc_kex_status, "supported")
        self.assertEqual(p2.pqc_negotiated_group, "SecP256r1MLKEM768")
        self.assertEqual(p2.pqc_negotiated_group_id, "0x11eb")
        self.assertTrue(p2.pqc_via_hrr)

        # 3. Draft-only X25519Kyber768Draft00 (0x6399)
        def pqc_draft_server(ch: bytes) -> bytes:
            info = _parse_client_hello_summary(ch)
            if VER_TLS13 in info["versions"]:
                grp = GROUP_X25519_KYBER768_DRAFT00 if GROUP_X25519_KYBER768_DRAFT00 in info["key_shares"] else GROUP_X25519
                return build_server_hello_record(
                    legacy_version=VER_TLS12,
                    cipher_suite=0x1301,
                    supported_version=VER_TLS13,
                    key_share_group=grp,
                )
            return build_alert_record(2, 70)

        p3 = probe_endpoint("93.184.216.34", 443, "draft.example.com", socket_factory=lambda _a, _t: MockSocket(pqc_draft_server))
        self.assertEqual(p3.pqc_kex_status, "draft-only")
        self.assertEqual(p3.pqc_negotiated_group, "X25519Kyber768Draft00")
        self.assertEqual(p3.pqc_negotiated_group_id, "0x6399")

        # 4. Classical-only TLS 1.3
        def classical_server(ch: bytes) -> bytes:
            info = _parse_client_hello_summary(ch)
            if VER_TLS13 in info["versions"]:
                return build_server_hello_record(
                    legacy_version=VER_TLS12,
                    cipher_suite=0x1301,
                    supported_version=VER_TLS13,
                    key_share_group=GROUP_X25519,
                )
            return build_alert_record(2, 70)

        p4 = probe_endpoint("93.184.216.34", 443, "classic.example.com", socket_factory=lambda _a, _t: MockSocket(classical_server))
        self.assertEqual(p4.pqc_kex_status, "classical-only")
        self.assertIsNone(p4.pqc_negotiated_group)

    def test_probe_budget_and_allow_private_opt_in(self) -> None:
        with self.assertRaises(SSRFError):
            resolve_host("127.0.0.1", allow_private=False)
        self.assertEqual(resolve_host("127.0.0.1", allow_private=True), ["127.0.0.1"])

        p = probe_endpoint(
            "127.0.0.1",
            443,
            "localhost",
            max_probes=3,
            socket_factory=lambda _a, _t: MockSocket(lambda _ch: build_alert_record()),
        )
        self.assertLessEqual(p.probes_sent, 3)

    def test_check_live_endpoint_end_to_end_mocked(self) -> None:
        cert_der = make_test_cert_der(
            san_dns=["app.example.com"],
            ekus=["1.3.6.1.5.5.7.3.1"],
            include_sct=False,
        )

        def mock_ssl(_ip: str, _port: int, _host: str, _t: float) -> SSLHandshakeInfo:
            return SSLHandshakeInfo(
                verified=True,
                verify_error=None,
                tls_version="TLSv1.3",
                cipher_name="TLS_AES_128_GCM_SHA256",
                cipher_bits=128,
                der_bytes=cert_der,
            )

        def mock_wire(ch: bytes) -> bytes:
            info = _parse_client_hello_summary(ch)
            vers = info["versions"] or [info["client_ver"]]
            if VER_TLS13 in vers:
                return build_server_hello_record(
                    legacy_version=VER_TLS12,
                    cipher_suite=0x1301,
                    supported_version=VER_TLS13,
                    key_share_group=GROUP_X25519,
                )
            if VER_TLS10 in vers:
                return build_server_hello_record(legacy_version=VER_TLS10, cipher_suite=0x002F)
            return build_alert_record(2, 70)

        res = check_live_endpoint(
            "127.0.0.1:8443",
            allow_private=True,
            socket_factory=lambda _a, _t: MockSocket(mock_wire),
            ssl_handshake_fn=mock_ssl,
        )
        ids = {f.rule_id for f in res.findings}
        self.assertIn("TLS014", ids)  # TLS 1.0 accepted
        self.assertIn("TLS024", ids)  # Classical-only HNDL exposure
        self.assertIn("TLS026", ids)  # RSA-2048 quantum-vulnerable cert
        self.assertIn("TLS028", ids)  # No OCSP stapling
        self.assertIn("TLS029", ids)  # No SCTs (cert or TLS ext)
        self.assertIn("TLS030", ids)  # No ALPN
        self.assertIsNotNone(res.pqc_readiness)
        assert res.pqc_readiness is not None
        self.assertEqual(res.pqc_readiness["kex_status"], "classical-only")
        self.assertEqual(res.pqc_readiness["hndl_risk"], "high")


class TestPQCReadinessOffline(unittest.TestCase):
    def test_pqc_mldsa_vs_transitional_vs_classical_certs(self) -> None:
        mldsa_cert = parse_certificate_der(make_pqc_cert_der())
        self.assertEqual(mldsa_cert.key_type, "ML-DSA-65")
        self.assertEqual(mldsa_cert.signature_alg, "ML-DSA-65")
        s_pqc, f_pqc = evaluate_cert_pqc(mldsa_cert, "pqc.pem")
        self.assertEqual(s_pqc["score"], 100)
        self.assertEqual(s_pqc["grade"], "A")
        self.assertEqual(s_pqc["status"], "pqc-ready")
        self.assertEqual(f_pqc, [])

        p384_cert = parse_certificate_der(
            make_test_cert_der(ec_curve_oid="1.3.132.0.34", san_dns=["ec.example.com"])
        )
        s_tr, f_tr = evaluate_cert_pqc(p384_cert, "p384.pem")
        self.assertEqual(s_tr["status"], "transitional")
        self.assertTrue(s_tr["cnsa2_transitional_key"])
        self.assertEqual(len(f_tr), 1)
        self.assertEqual(f_tr[0].rule_id, "TLS026")

        rsa2048 = parse_certificate_der(make_test_cert_der(rsa_bits=2048, san_dns=["rsa.example.com"]))
        s_cl, f_cl = evaluate_cert_pqc(rsa2048, "rsa.pem")
        self.assertEqual(s_cl["status"], "quantum-vulnerable")
        self.assertFalse(s_cl["cnsa2_transitional_key"])
        self.assertEqual(f_cl[0].rule_id, "TLS026")

    def test_config_pqc_readiness(self) -> None:
        pqc_nginx = """
        server {
            listen 443 ssl;
            ssl_protocols TLSv1.3;
            ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
        }
        """
        s_ok, f_ok = evaluate_config_pqc(pqc_nginx, "nginx.conf")
        self.assertEqual(s_ok["score"], 100)
        self.assertEqual(s_ok["status"], "hybrid-kex-ready")
        self.assertEqual(f_ok, [])

        classic_nginx = "server { listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3; }"
        s_cl, f_cl = evaluate_config_pqc(classic_nginx, "nginx.conf")
        self.assertEqual(s_cl["status"], "classical-only")
        self.assertEqual(f_cl[0].rule_id, "TLS027")


class TestBaselinesAndReports(unittest.TestCase):
    def test_hosts_file_and_baseline_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hf = Path(tmp) / "hosts.txt"
            hf.write_text("# prod hosts\nexample.com\n\nhttps://api.example.com:8443 # comment\nexample.com\n", encoding="utf-8")
            hosts = load_hosts_file(hf)
            self.assertEqual(hosts, ["example.com", "https://api.example.com:8443"])

            f1 = Finding(rule_id="TLS024", severity="warning", message="No PQC", target="example.com:443")
            f2 = Finding(rule_id="TLS014", severity="error", message="TLS 1.0", target="example.com:443")
            snap = build_baseline(
                [f1],
                endpoints=[{"target": "example.com:443", "protocols_supported": ["TLSv1.2", "TLSv1.3"], "pqc_kex_status": "classical-only"}],
            )
            bp = Path(tmp) / "baseline.json"
            save_baseline(bp, snap)
            loaded = load_baseline(bp)

            diff = diff_baseline(
                loaded,
                [f1, f2],
                endpoints=[{"target": "example.com:443", "protocols_supported": ["TLSv1.0", "TLSv1.2", "TLSv1.3"], "pqc_kex_status": "supported"}],
            )
            self.assertEqual(len(diff.new_findings), 1)
            self.assertEqual(diff.new_findings[0].rule_id, "TLS014")
            self.assertEqual(len(diff.unchanged_findings), 1)
            self.assertEqual(len(diff.resolved_findings), 0)
            self.assertEqual(len(diff.endpoint_drift), 1)
            self.assertIn("pqc_kex_status", diff.endpoint_drift[0]["changes"])

    def test_html_csv_and_cli_baseline_and_pqc_flags(self) -> None:
        findings = [
            Finding(rule_id="TLS024", severity="warning", message="No <script>alert(1)</script> PQC", target="app.example.com:443", line=12),
        ]
        csv_text = format_csv(findings)
        rows = list(csv.reader(io.StringIO(csv_text)))
        self.assertEqual(rows[0][0], "target")
        self.assertEqual(rows[1][3], "TLS024")
        self.assertEqual(rows[1][1], "12")

        html_text = format_html(
            findings,
            targets=1,
            pqc_readiness={"grade": "D", "score": 25, "status": "classical-only"},
            baseline_diff={"new_count": 1, "resolved_count": 0, "unchanged_count": 0, "endpoint_drift_count": 0},
        )
        self.assertIn("<!DOCTYPE html>", html_text)
        self.assertNotIn("<script>alert(1)</script>", html_text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_text)
        self.assertIn("PQC Readiness", html_text)
        self.assertIn("Baseline Drift", html_text)

        # CLI end-to-end: cert --pqc + --write-baseline + --baseline + --format html/csv
        with tempfile.TemporaryDirectory() as tmp:
            cert_path = Path(tmp) / "leaf.pem"
            cert_path.write_bytes(to_pem(make_test_cert_der(san_dns=["a.example.com"], ekus=["1.3.6.1.5.5.7.3.1"])))
            base_path = Path(tmp) / "base.json"
            html_out = Path(tmp) / "report.html"
            csv_out = Path(tmp) / "report.csv"

            rc1 = cli_main(["cert", str(cert_path), "--pqc", "--write-baseline", str(base_path), "--format", "html", "--output", str(html_out), "--fail-on", "info"])
            self.assertEqual(rc1, 1)  # TLS026 info finding emitted
            self.assertIn("TLS026", html_out.read_text(encoding="utf-8"))

            # Re-run against baseline: zero NEW findings -> exit 0!
            rc2 = cli_main(["cert", str(cert_path), "--pqc", "--baseline", str(base_path), "--format", "csv", "--output", str(csv_out), "--fail-on", "info"])
            self.assertEqual(rc2, 0)
            self.assertIn("TLS026", csv_out.read_text(encoding="utf-8"))

    def test_rule_catalog_and_mcp_pqc_output(self) -> None:
        self.assertEqual(len(RULES), 30)
        self.assertIn("TLS024", RULES)
        self.assertIn("TLS030", RULES)

        resp = handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "audit_tls_config",
                    "arguments": {"config": "server { listen 443 ssl; ssl_protocols TLSv1.3; }", "pqc": True},
                },
            }
        )
        assert resp is not None
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertIn("pqc_readiness", payload)
        self.assertTrue(any(f["rule_id"] == "TLS027" for f in payload["findings"]))


if __name__ == "__main__":
    unittest.main()
