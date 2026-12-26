"""Pure-Python stdlib raw TLS wire prober for multi-protocol, weak cipher, PQC KEX, and extension detection.

Zero external dependencies: builds RFC-compliant TLS ClientHello records and parses
ServerHello, HelloRetryRequest, CertificateStatus, and Alert responses directly over
raw TCP sockets so legacy protocols (SSLv3/TLS 1.0/1.1), weak cipher classes, and
NIST FIPS 203 Post-Quantum hybrid key exchange (X25519MLKEM768 / SecP256r1MLKEM768)
are accurately detected regardless of local OpenSSL defaults.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass, field
from typing import Any, Callable

# TLS Record ContentTypes
RECORD_ALERT = 0x15
RECORD_HANDSHAKE = 0x16

# Handshake Types
HS_CLIENT_HELLO = 0x01
HS_SERVER_HELLO = 0x02
HS_CERTIFICATE = 0x0B
HS_CERTIFICATE_STATUS = 0x16

# Protocol Versions
VER_SSLV3 = 0x0300
VER_TLS10 = 0x0301
VER_TLS11 = 0x0302
VER_TLS12 = 0x0303
VER_TLS13 = 0x0304

VERSION_NAMES: dict[int, str] = {
    VER_SSLV3: "SSLv3",
    VER_TLS10: "TLSv1.0",
    VER_TLS11: "TLSv1.1",
    VER_TLS12: "TLSv1.2",
    VER_TLS13: "TLSv1.3",
}

DEPRECATED_WIRE_VERSIONS = {VER_SSLV3, VER_TLS10, VER_TLS11}

# RFC 8446 Section 4.1.3 HelloRetryRequest special ServerHello.random
HRR_MAGIC_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

# TLS Extensions
EXT_SERVER_NAME = 0x0000
EXT_STATUS_REQUEST = 0x0005
EXT_SUPPORTED_GROUPS = 0x000A
EXT_EC_POINT_FORMATS = 0x000B
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_ALPN = 0x0010
EXT_SCT = 0x0012
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_KEY_SHARE = 0x0033

# IANA Named Groups (Classical + NIST FIPS 203 PQC Hybrid + Legacy Draft)
GROUP_SECP256R1 = 0x0017
GROUP_SECP384R1 = 0x0018
GROUP_X25519 = 0x001D
GROUP_SECP256R1_MLKEM768 = 0x11EB
GROUP_X25519_MLKEM768 = 0x11EC
GROUP_SECP384R1_MLKEM1024 = 0x11ED
GROUP_X25519_KYBER768_DRAFT00 = 0x6399

NAMED_GROUPS: dict[int, str] = {
    GROUP_SECP256R1: "secp256r1",
    GROUP_SECP384R1: "secp384r1",
    GROUP_X25519: "x25519",
    GROUP_SECP256R1_MLKEM768: "SecP256r1MLKEM768",
    GROUP_X25519_MLKEM768: "X25519MLKEM768",
    GROUP_SECP384R1_MLKEM1024: "SecP384r1MLKEM1024",
    GROUP_X25519_KYBER768_DRAFT00: "X25519Kyber768Draft00",
}

STANDARD_PQC_GROUPS = {
    GROUP_X25519_MLKEM768,
    GROUP_SECP256R1_MLKEM768,
    GROUP_SECP384R1_MLKEM1024,
}
DRAFT_PQC_GROUPS = {GROUP_X25519_KYBER768_DRAFT00}

# Valid uncompressed NIST P-256 generator point G (65 bytes) so strict TLS stacks
# validating curve membership accept dummy key shares cleanly.
_P256_VALID_POINT = bytes.fromhex(
    "04"
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)
# ML-KEM-768 encapsulation key is 1184 bytes of 12-bit integers < 3329;
# repeating 0x01 yields 12-bit values 0x101 (257 < 3329), passing FIPS 203 modulus validation.
_MLKEM768_VALID_DUMMY_EK = b"\x01" * 1184
_X25519_VALID_DUMMY_PK = bytes([9]) + b"\x00" * 31  # X25519 basepoint u=9

# Cipher Suite Catalog (IANA IDs -> Name)
CIPHER_NAMES: dict[int, str] = {
    # TLS 1.3
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    # Modern TLS 1.2 ECDHE AEAD
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    # CBC-SHA1
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    # Static RSA (non-PFS)
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    # RC4
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    # 3DES
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    # NULL
    0x0001: "TLS_RSA_WITH_NULL_MD5",
    0x0002: "TLS_RSA_WITH_NULL_SHA",
    0x003B: "TLS_RSA_WITH_NULL_SHA256",
    0xC001: "TLS_ECDH_ECDSA_WITH_NULL_SHA",
    0xC006: "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
    # EXPORT
    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
    0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x000B: "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA",
    0x000E: "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0011: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
    0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0019: "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
    # Anonymous (aNULL)
    0x0018: "TLS_DH_anon_WITH_RC4_128_MD5",
    0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
    0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA",
    0x003A: "TLS_DH_anon_WITH_AES_256_CBC_SHA",
    0xC015: "TLS_ECDH_anon_WITH_NULL_SHA",
    0xC016: "TLS_ECDH_anon_WITH_RC4_128_SHA",
    0xC017: "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
    0xC018: "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
    0xC019: "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
}

TLS13_SUITES = [0x1301, 0x1302, 0x1303]
TLS12_MODERN_SUITES = [0xC02F, 0xC030, 0xC02B, 0xC02C, 0xCCA8, 0xCCA9]
LEGACY_COMPAT_SUITES = [
    0xC02F, 0xC030, 0xC02B, 0xC02C,
    0xC013, 0xC014, 0xC009, 0xC00A,
    0x002F, 0x0035, 0x000A,
]

# Targeted weak cipher class probes: (class_name, severity_tier, suite_ids)
# severity_tier: "broken" -> TLS015 (error), "legacy" -> TLS023 (warning)
WEAK_CIPHER_PROBES: list[tuple[str, str, list[int]]] = [
    ("NULL", "broken", [0x0001, 0x0002, 0x003B, 0xC001, 0xC006]),
    ("EXPORT", "broken", [0x0003, 0x0006, 0x0008, 0x000B, 0x000E, 0x0011, 0x0014, 0x0019]),
    ("ANON", "broken", [0x0018, 0x001B, 0x0034, 0x003A, 0xC015, 0xC016, 0xC017, 0xC018, 0xC019]),
    ("RC4", "broken", [0x0004, 0x0005, 0xC007, 0xC011]),
    ("3DES", "broken", [0x000A, 0x0016, 0xC008, 0xC012]),
    ("CBC_SHA1", "legacy", [0xC013, 0xC014, 0xC009, 0xC00A, 0x002F, 0x0035]),
    ("STATIC_RSA", "legacy", [0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035]),
]

MAX_PROBES_PER_HOST = 20
MAX_READ_BYTES = 16384

SocketFactory = Callable[[tuple[str, int], float], Any]


def _default_socket_factory(addr: tuple[str, int], timeout: float) -> socket.socket:
    return socket.create_connection(addr, timeout=timeout)


def _ext(ext_type: int, payload: bytes) -> bytes:
    return struct.pack(">HH", ext_type, len(payload)) + payload


def _build_sni_ext(host: str) -> bytes:
    host_b = host.encode("ascii", errors="ignore")
    entry = struct.pack(">BH", 0, len(host_b)) + host_b
    return _ext(EXT_SERVER_NAME, struct.pack(">H", len(entry)) + entry)


def _build_status_request_ext() -> bytes:
    # status_type=1 (ocsp), responder_id_list=0, request_extensions=0
    return _ext(EXT_STATUS_REQUEST, b"\x01\x00\x00\x00\x00")


def _build_alpn_ext(protocols: list[str]) -> bytes:
    encoded = b"".join(struct.pack(">B", len(p.encode("ascii"))) + p.encode("ascii") for p in protocols)
    return _ext(EXT_ALPN, struct.pack(">H", len(encoded)) + encoded)


def _build_sct_ext() -> bytes:
    return _ext(EXT_SCT, b"")


def _build_supported_groups_ext(groups: list[int]) -> bytes:
    body = b"".join(struct.pack(">H", g) for g in groups)
    return _ext(EXT_SUPPORTED_GROUPS, struct.pack(">H", len(body)) + body)


def _build_ec_point_formats_ext() -> bytes:
    return _ext(EXT_EC_POINT_FORMATS, b"\x01\x00")


def _build_signature_algorithms_ext() -> bytes:
    algs = [
        0x0403,  # ecdsa_secp256r1_sha256
        0x0804,  # rsa_pss_rsae_sha256
        0x0401,  # rsa_pkcs1_sha256
        0x0503,  # ecdsa_secp384r1_sha384
        0x0805,  # rsa_pss_rsae_sha384
        0x0501,  # rsa_pkcs1_sha384
        0x0806,  # rsa_pss_rsae_sha512
        0x0601,  # rsa_pkcs1_sha512
        0x0201,  # rsa_pkcs1_sha1
    ]
    body = b"".join(struct.pack(">H", a) for a in algs)
    return _ext(EXT_SIGNATURE_ALGORITHMS, struct.pack(">H", len(body)) + body)


def _build_supported_versions_ext(versions: list[int]) -> bytes:
    body = b"".join(struct.pack(">H", v) for v in versions)
    return _ext(EXT_SUPPORTED_VERSIONS, struct.pack(">B", len(body)) + body)


def _dummy_key_share_for_group(group: int) -> bytes:
    if group == GROUP_X25519_MLKEM768:
        # draft-ietf-tls-ecdhe-mlkem: ML-KEM-768 ek (1184) || X25519 pk (32) = 1216 bytes
        return _MLKEM768_VALID_DUMMY_EK + _X25519_VALID_DUMMY_PK
    if group == GROUP_SECP256R1_MLKEM768:
        # P-256 uncompressed point (65) || ML-KEM-768 ek (1184) = 1249 bytes
        return _P256_VALID_POINT + _MLKEM768_VALID_DUMMY_EK
    if group == GROUP_X25519_KYBER768_DRAFT00:
        # X25519 pk (32) || Kyber768 pk (1184) = 1216 bytes
        return _X25519_VALID_DUMMY_PK + _MLKEM768_VALID_DUMMY_EK
    if group == GROUP_X25519:
        return _X25519_VALID_DUMMY_PK
    if group == GROUP_SECP256R1:
        return _P256_VALID_POINT
    return b"\x01" * 32


def _build_key_share_ext(groups: list[int]) -> bytes:
    entries: list[bytes] = []
    for g in groups:
        pub = _dummy_key_share_for_group(g)
        entries.append(struct.pack(">HH", g, len(pub)) + pub)
    body = b"".join(entries)
    return _ext(EXT_KEY_SHARE, struct.pack(">H", len(body)) + body)


def build_client_hello(
    *,
    server_name: str | None,
    record_version: int,
    client_version: int,
    cipher_suites: list[int],
    supported_versions: list[int] | None = None,
    supported_groups: list[int] | None = None,
    key_share_groups: list[int] | None = None,
    request_ocsp: bool = False,
    request_sct: bool = False,
    alpn_protocols: list[str] | None = None,
    include_extensions: bool = True,
    random_bytes: bytes | None = None,
) -> bytes:
    """Construct a complete TLS ClientHello record."""
    rand = random_bytes if (random_bytes and len(random_bytes) == 32) else os.urandom(32)
    session_id = os.urandom(32) if (supported_versions and VER_TLS13 in supported_versions) else b""
    suites_bytes = b"".join(struct.pack(">H", c) for c in cipher_suites)

    body = bytearray()
    body += struct.pack(">H", client_version)
    body += rand
    body += struct.pack(">B", len(session_id)) + session_id
    body += struct.pack(">H", len(suites_bytes)) + suites_bytes
    body += b"\x01\x00"  # compression_methods: null

    if include_extensions:
        exts = bytearray()
        if server_name:
            exts += _build_sni_ext(server_name)
        if request_ocsp:
            exts += _build_status_request_ext()
        if request_sct:
            exts += _build_sct_ext()
        if alpn_protocols:
            exts += _build_alpn_ext(alpn_protocols)
        groups = supported_groups if supported_groups is not None else [GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1]
        if groups:
            exts += _build_supported_groups_ext(groups)
        exts += _build_ec_point_formats_ext()
        exts += _build_signature_algorithms_ext()
        if supported_versions:
            exts += _build_supported_versions_ext(supported_versions)
        if key_share_groups:
            exts += _build_key_share_ext(key_share_groups)
        body += struct.pack(">H", len(exts)) + exts

    hs_len = len(body)
    handshake = struct.pack(">B", HS_CLIENT_HELLO) + hs_len.to_bytes(3, "big") + bytes(body)
    record = struct.pack(">BHH", RECORD_HANDSHAKE, record_version, len(handshake)) + handshake
    return record


@dataclass
class ServerHelloParsed:
    accepted: bool
    is_hello_retry_request: bool = False
    legacy_version: int | None = None
    negotiated_version: int | None = None
    cipher_suite: int | None = None
    key_share_group: int | None = None
    ocsp_stapled: bool = False
    sct_extension_present: bool = False
    sct_count: int = 0
    alpn_protocol: str | None = None
    alert_level: int | None = None
    alert_description: int | None = None
    error: str | None = None

    @property
    def negotiated_version_name(self) -> str | None:
        if self.negotiated_version is None:
            return None
        return VERSION_NAMES.get(self.negotiated_version, f"0x{self.negotiated_version:04x}")

    @property
    def cipher_name(self) -> str | None:
        if self.cipher_suite is None:
            return None
        return CIPHER_NAMES.get(self.cipher_suite, f"0x{self.cipher_suite:04x}")

    @property
    def key_share_group_name(self) -> str | None:
        if self.key_share_group is None:
            return None
        return NAMED_GROUPS.get(self.key_share_group, f"0x{self.key_share_group:04x}")


def parse_server_hello_records(data: bytes) -> ServerHelloParsed:
    """Parse one or more TLS records returned by a server after ClientHello."""
    if len(data) < 5:
        return ServerHelloParsed(accepted=False, error="Empty or truncated TLS response")

    offset = 0
    handshake_buf = bytearray()
    while offset + 5 <= len(data):
        rec_type, _rec_ver, rec_len = struct.unpack(">BHH", data[offset : offset + 5])
        offset += 5
        payload = data[offset : offset + rec_len]
        offset += rec_len

        if rec_type == RECORD_ALERT:
            if len(payload) >= 2:
                return ServerHelloParsed(
                    accepted=False,
                    alert_level=payload[0],
                    alert_description=payload[1],
                )
            return ServerHelloParsed(accepted=False, error="Truncated TLS alert")
        if rec_type == RECORD_HANDSHAKE:
            handshake_buf.extend(payload)
        else:
            break

    if len(handshake_buf) < 4:
        return ServerHelloParsed(accepted=False, error="No handshake message in server response")

    result: ServerHelloParsed | None = None
    hs_off = 0
    while hs_off + 4 <= len(handshake_buf):
        hs_type = handshake_buf[hs_off]
        hs_len = int.from_bytes(handshake_buf[hs_off + 1 : hs_off + 4], "big")
        hs_off += 4
        hs_body = bytes(handshake_buf[hs_off : hs_off + hs_len])
        hs_off += hs_len

        if hs_type == HS_SERVER_HELLO and result is None:
            result = _parse_server_hello_body(hs_body)
        elif hs_type == HS_CERTIFICATE_STATUS and result is not None:
            result.ocsp_stapled = True

    return result or ServerHelloParsed(accepted=False, error="ServerHello not found in response")


def _parse_server_hello_body(body: bytes) -> ServerHelloParsed:
    # legacy_version (2) + random (32) + session_id_len (1)
    if len(body) < 35:
        return ServerHelloParsed(accepted=False, error="Truncated ServerHello")

    legacy_version = struct.unpack(">H", body[0:2])[0]
    server_random = body[2:34]
    is_hrr = server_random == HRR_MAGIC_RANDOM

    pos = 34
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 3 > len(body):
        return ServerHelloParsed(accepted=False, error="Truncated ServerHello cipher suite")

    cipher_suite = struct.unpack(">H", body[pos : pos + 2])[0]
    pos += 3  # cipher_suite (2) + compression_method (1)

    negotiated_version = legacy_version
    key_share_group: int | None = None
    ocsp_stapled = False
    sct_present = False
    sct_count = 0
    alpn_proto: str | None = None

    if pos + 2 <= len(body):
        exts_len = struct.unpack(">H", body[pos : pos + 2])[0]
        pos += 2
        exts_end = min(len(body), pos + exts_len)
        while pos + 4 <= exts_end:
            ext_type, ext_len = struct.unpack(">HH", body[pos : pos + 4])
            pos += 4
            ext_data = body[pos : pos + ext_len]
            pos += ext_len

            if ext_type == EXT_SUPPORTED_VERSIONS and len(ext_data) == 2:
                negotiated_version = struct.unpack(">H", ext_data)[0]
            elif ext_type == EXT_KEY_SHARE and len(ext_data) >= 2:
                # Works for both ServerHello (group:2 + len:2 + data) and HelloRetryRequest (group:2)
                key_share_group = struct.unpack(">H", ext_data[0:2])[0]
            elif ext_type == EXT_STATUS_REQUEST:
                ocsp_stapled = True
            elif ext_type == EXT_SCT:
                sct_present = True
                sct_count = _count_scts(ext_data)
            elif ext_type == EXT_ALPN and len(ext_data) >= 3:
                list_len = struct.unpack(">H", ext_data[0:2])[0]
                if 2 + list_len <= len(ext_data) and list_len >= 2:
                    p_len = ext_data[2]
                    if 3 + p_len <= len(ext_data):
                        alpn_proto = ext_data[3 : 3 + p_len].decode("ascii", errors="ignore")

    return ServerHelloParsed(
        accepted=True,
        is_hello_retry_request=is_hrr,
        legacy_version=legacy_version,
        negotiated_version=negotiated_version,
        cipher_suite=cipher_suite,
        key_share_group=key_share_group,
        ocsp_stapled=ocsp_stapled,
        sct_extension_present=sct_present,
        sct_count=sct_count,
        alpn_protocol=alpn_proto,
    )


def _count_scts(ext_data: bytes) -> int:
    if len(ext_data) < 2:
        return 0
    total_len = struct.unpack(">H", ext_data[0:2])[0]
    pos = 2
    end = min(len(ext_data), 2 + total_len)
    count = 0
    while pos + 2 <= end:
        sct_len = struct.unpack(">H", ext_data[pos : pos + 2])[0]
        pos += 2 + sct_len
        if sct_len > 0 and pos <= end:
            count += 1
        else:
            break
    return count


def _send_probe(
    ip: str,
    port: int,
    client_hello: bytes,
    *,
    timeout: float,
    socket_factory: SocketFactory,
) -> ServerHelloParsed:
    try:
        with socket_factory((ip, port), timeout) as sock:
            if hasattr(sock, "settimeout"):
                sock.settimeout(timeout)
            sock.sendall(client_hello)
            chunks = bytearray()
            while len(chunks) < MAX_READ_BYTES:
                try:
                    chunk = sock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.extend(chunk)
                if len(chunks) >= 5:
                    first_len = struct.unpack(">H", chunks[3:5])[0]
                    if len(chunks) >= 5 + first_len:
                        if chunks[0] == RECORD_ALERT or chunks[0] == RECORD_HANDSHAKE:
                            break
            return parse_server_hello_records(bytes(chunks))
    except (OSError, TimeoutError) as exc:
        return ServerHelloParsed(accepted=False, error=str(exc))


@dataclass
class WeakCipherHit:
    cipher_class: str
    severity_tier: str  # "broken" | "legacy"
    protocol: str
    cipher_id: int
    cipher_name: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "cipher_class": self.cipher_class,
            "severity_tier": self.severity_tier,
            "protocol": self.protocol,
            "cipher_id": f"0x{self.cipher_id:04x}",
            "cipher_name": self.cipher_name,
        }


@dataclass
class EndpointProbeResult:
    protocols_supported: list[str] = field(default_factory=list)
    protocol_ciphers: dict[str, str] = field(default_factory=dict)
    weak_ciphers: list[WeakCipherHit] = field(default_factory=list)
    pqc_kex_status: str = "not-applicable"  # "supported" | "draft-only" | "classical-only" | "not-applicable"
    pqc_negotiated_group: str | None = None
    pqc_negotiated_group_id: str | None = None
    pqc_via_hrr: bool = False
    ocsp_stapled: bool = False
    sct_tls_extension: bool = False
    sct_tls_count: int = 0
    alpn_protocol: str | None = None
    probes_sent: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocols_supported": self.protocols_supported,
            "protocol_ciphers": self.protocol_ciphers,
            "weak_ciphers": [w.to_dict() for w in self.weak_ciphers],
            "pqc_kex_status": self.pqc_kex_status,
            "pqc_negotiated_group": self.pqc_negotiated_group,
            "pqc_negotiated_group_id": self.pqc_negotiated_group_id,
            "pqc_via_hrr": self.pqc_via_hrr,
            "ocsp_stapled": self.ocsp_stapled,
            "sct_tls_extension": self.sct_tls_extension,
            "sct_tls_count": self.sct_tls_count,
            "alpn_protocol": self.alpn_protocol,
            "probes_sent": self.probes_sent,
        }


def probe_endpoint(
    ip: str,
    port: int,
    server_name: str,
    *,
    timeout: float = 5.0,
    probe_protocols: bool = True,
    probe_ciphers: bool = True,
    probe_pqc: bool = True,
    max_probes: int = MAX_PROBES_PER_HOST,
    socket_factory: SocketFactory | None = None,
) -> EndpointProbeResult:
    """Run bounded raw TLS wire probes against (ip, port) for protocols, weak ciphers, PQC KEX, and extensions."""
    sf = socket_factory or _default_socket_factory
    res = EndpointProbeResult()
    budget = max(1, min(max_probes, MAX_PROBES_PER_HOST))

    def _run(ch: bytes) -> ServerHelloParsed:
        if res.probes_sent >= budget:
            return ServerHelloParsed(accepted=False, error="Probe budget exhausted")
        res.probes_sent += 1
        return _send_probe(ip, port, ch, timeout=timeout, socket_factory=sf)

    def _record_extensions(sh: ServerHelloParsed) -> None:
        if sh.ocsp_stapled:
            res.ocsp_stapled = True
        if sh.sct_extension_present:
            res.sct_tls_extension = True
            res.sct_tls_count = max(res.sct_tls_count, sh.sct_count)
        if sh.alpn_protocol and not res.alpn_protocol:
            res.alpn_protocol = sh.alpn_protocol

    # 1. Bounded multi-protocol probing (SSLv3 -> TLS 1.3)
    if probe_protocols:
        ch_13 = build_client_hello(
            server_name=server_name,
            record_version=VER_TLS10,
            client_version=VER_TLS12,
            cipher_suites=TLS13_SUITES,
            supported_versions=[VER_TLS13],
            supported_groups=[GROUP_X25519, GROUP_SECP256R1],
            key_share_groups=[GROUP_X25519],
            request_ocsp=True,
            request_sct=True,
            alpn_protocols=["h2", "http/1.1"],
        )
        sh_13 = _run(ch_13)
        if sh_13.accepted and sh_13.negotiated_version == VER_TLS13:
            res.protocols_supported.append("TLSv1.3")
            if sh_13.cipher_name:
                res.protocol_ciphers["TLSv1.3"] = sh_13.cipher_name
            _record_extensions(sh_13)

        ch_12 = build_client_hello(
            server_name=server_name,
            record_version=VER_TLS10,
            client_version=VER_TLS12,
            cipher_suites=TLS12_MODERN_SUITES + LEGACY_COMPAT_SUITES,
            supported_versions=[VER_TLS12],
            supported_groups=[GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1],
            request_ocsp=True,
            request_sct=True,
            alpn_protocols=["h2", "http/1.1"],
        )
        sh_12 = _run(ch_12)
        if sh_12.accepted and sh_12.negotiated_version == VER_TLS12:
            res.protocols_supported.append("TLSv1.2")
            if sh_12.cipher_name:
                res.protocol_ciphers["TLSv1.2"] = sh_12.cipher_name
            _record_extensions(sh_12)

        for ver_code, ver_name, use_exts in (
            (VER_TLS11, "TLSv1.1", True),
            (VER_TLS10, "TLSv1.0", True),
            (VER_SSLV3, "SSLv3", False),
        ):
            ch_leg = build_client_hello(
                server_name=server_name if use_exts else None,
                record_version=ver_code,
                client_version=ver_code,
                cipher_suites=LEGACY_COMPAT_SUITES,
                supported_versions=[ver_code] if use_exts else None,
                include_extensions=use_exts,
            )
            sh_leg = _run(ch_leg)
            if sh_leg.accepted and sh_leg.negotiated_version == ver_code:
                res.protocols_supported.append(ver_name)
                if sh_leg.cipher_name:
                    res.protocol_ciphers[ver_name] = sh_leg.cipher_name

    # 2. Targeted weak cipher-suite class enumeration
    if probe_ciphers:
        cipher_probe_ver: int | None = None
        if not probe_protocols:
            cipher_probe_ver = VER_TLS12
        else:
            for v_name, v_code in (("TLSv1.2", VER_TLS12), ("TLSv1.1", VER_TLS11), ("TLSv1.0", VER_TLS10)):
                if v_name in res.protocols_supported:
                    cipher_probe_ver = v_code
                    break

        if cipher_probe_ver is not None:
            for class_name, tier, suites in WEAK_CIPHER_PROBES:
                ch_weak = build_client_hello(
                    server_name=server_name,
                    record_version=VER_TLS10,
                    client_version=cipher_probe_ver,
                    cipher_suites=suites,
                    supported_versions=[cipher_probe_ver],
                    supported_groups=[GROUP_SECP256R1, GROUP_SECP384R1],
                )
                sh_w = _run(ch_weak)
                if sh_w.accepted and sh_w.cipher_suite in suites:
                    res.weak_ciphers.append(
                        WeakCipherHit(
                            cipher_class=class_name,
                            severity_tier=tier,
                            protocol=sh_w.negotiated_version_name or VERSION_NAMES.get(cipher_probe_ver, "TLSv1.2"),
                            cipher_id=sh_w.cipher_suite,
                            cipher_name=sh_w.cipher_name or f"0x{sh_w.cipher_suite:04x}",
                        )
                    )

    # 3. Post-Quantum Cryptography (PQC) hybrid key-exchange probing (TLS 1.3)
    if probe_pqc:
        if probe_protocols and "TLSv1.3" not in res.protocols_supported:
            res.pqc_kex_status = "classical-only"
        else:
            ch_pqc1 = build_client_hello(
                server_name=server_name,
                record_version=VER_TLS10,
                client_version=VER_TLS12,
                cipher_suites=TLS13_SUITES,
                supported_versions=[VER_TLS13],
                supported_groups=[
                    GROUP_X25519_MLKEM768,
                    GROUP_SECP256R1_MLKEM768,
                    GROUP_X25519_KYBER768_DRAFT00,
                    GROUP_X25519,
                    GROUP_SECP256R1,
                ],
                key_share_groups=[GROUP_X25519_MLKEM768, GROUP_X25519],
                request_ocsp=True,
                request_sct=True,
                alpn_protocols=["h2", "http/1.1"],
            )
            sh_pqc = _run(ch_pqc1)
            if sh_pqc.accepted and sh_pqc.negotiated_version == VER_TLS13:
                _record_extensions(sh_pqc)
                grp = sh_pqc.key_share_group
                if grp in STANDARD_PQC_GROUPS:
                    res.pqc_kex_status = "supported"
                    res.pqc_negotiated_group = sh_pqc.key_share_group_name
                    res.pqc_negotiated_group_id = f"0x{grp:04x}"
                    res.pqc_via_hrr = sh_pqc.is_hello_retry_request
                elif grp in DRAFT_PQC_GROUPS:
                    res.pqc_kex_status = "draft-only"
                    res.pqc_negotiated_group = sh_pqc.key_share_group_name
                    res.pqc_negotiated_group_id = f"0x{grp:04x}"
                    res.pqc_via_hrr = sh_pqc.is_hello_retry_request
                else:
                    ch_pqc2 = build_client_hello(
                        server_name=server_name,
                        record_version=VER_TLS10,
                        client_version=VER_TLS12,
                        cipher_suites=TLS13_SUITES,
                        supported_versions=[VER_TLS13],
                        supported_groups=[
                            GROUP_SECP256R1_MLKEM768,
                            GROUP_X25519_KYBER768_DRAFT00,
                            GROUP_X25519,
                        ],
                        key_share_groups=[GROUP_SECP256R1_MLKEM768, GROUP_X25519_KYBER768_DRAFT00],
                    )
                    sh_pqc2 = _run(ch_pqc2)
                    grp2 = sh_pqc2.key_share_group if (sh_pqc2.accepted and sh_pqc2.negotiated_version == VER_TLS13) else None
                    if grp2 in STANDARD_PQC_GROUPS:
                        res.pqc_kex_status = "supported"
                        res.pqc_negotiated_group = sh_pqc2.key_share_group_name
                        res.pqc_negotiated_group_id = f"0x{grp2:04x}"
                        res.pqc_via_hrr = sh_pqc2.is_hello_retry_request
                    elif grp2 in DRAFT_PQC_GROUPS:
                        res.pqc_kex_status = "draft-only"
                        res.pqc_negotiated_group = sh_pqc2.key_share_group_name
                        res.pqc_negotiated_group_id = f"0x{grp2:04x}"
                        res.pqc_via_hrr = sh_pqc2.is_hello_retry_request
                    else:
                        res.pqc_kex_status = "classical-only"
            else:
                res.pqc_kex_status = "classical-only"

    return res
