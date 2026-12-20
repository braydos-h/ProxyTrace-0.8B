"""TLS record and ClientHello/ServerHello parsing without decryption.

The functions here operate on the cleartext TLS handshake. They intentionally do
not attempt to decrypt application data. JA3 and JA4 are implemented from their
public specifications; GREASE values are ignored.
"""
from __future__ import annotations

import hashlib
import struct
from collections.abc import Iterable
from dataclasses import dataclass, field

GREASE = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}


def _u16(data: bytes, off: int) -> int:
    return struct.unpack("!H", data[off:off + 2])[0]


def _u24(data: bytes, off: int) -> int:
    return int.from_bytes(data[off:off + 3], "big")


def _hex4(values: Iterable[int], skip_grease: bool = True) -> list[str]:
    out = []
    for v in values:
        if skip_grease and v in GREASE:
            continue
        out.append(f"{v:04x}")
    return out


@dataclass
class TLSSummary:
    client_hello_len: int = 0
    server_hello_len: int = 0
    record_lengths: list[int] = field(default_factory=list)
    handshake_record_count: int = 0
    app_record_count: int = 0
    tls_version: str = ""
    cipher_count: int = 0
    extension_count: int = 0
    alpn: str = ""
    sni_present: bool = False
    sni_len: int = 0
    ja3: str = ""
    ja4: str = ""
    server_cipher: str = ""
    server_alpn: str = ""
    client_random_present: bool = False
    server_random_present: bool = False
    parse_error: str = ""

    def as_dict(self) -> dict:
        return {
            "client_hello_len": self.client_hello_len,
            "server_hello_len": self.server_hello_len,
            "record_lengths": self.record_lengths,
            "handshake_record_count": self.handshake_record_count,
            "app_record_count": self.app_record_count,
            "tls_version": self.tls_version,
            "cipher_count": self.cipher_count,
            "extension_count": self.extension_count,
            "alpn": self.alpn,
            "sni_present": self.sni_present,
            "sni_len": self.sni_len,
            "ja3": self.ja3,
            "ja4": self.ja4,
            "server_cipher": self.server_cipher,
            "server_alpn": self.server_alpn,
            "client_random_present": self.client_random_present,
            "server_random_present": self.server_random_present,
            "parse_error": self.parse_error,
        }


def split_records(data: bytes) -> list[tuple[int, int, bytes]]:
    records = []
    i = 0
    while i + 5 <= len(data):
        ctype = data[i]
        version = _u16(data, i + 1)
        length = _u16(data, i + 3)
        if i + 5 + length > len(data):
            break
        records.append((ctype, version, data[i + 5:i + 5 + length]))
        i += 5 + length
    return records


def parse_client_hello(body: bytes) -> dict:
    if len(body) < 34:
        raise ValueError("short ClientHello")
    pos = 0
    legacy_version = _u16(body, pos); pos += 2
    random = body[pos:pos + 32]; pos += 32
    sid_len = body[pos]; pos += 1
    session_id = body[pos:pos + sid_len]; pos += sid_len
    cs_len = _u16(body, pos); pos += 2
    ciphers = []
    for i in range(0, cs_len, 2):
        if pos + i + 2 <= len(body):
            ciphers.append(_u16(body, pos + i))
    pos += cs_len
    comp_len = body[pos]; pos += 1
    pos += comp_len
    extensions = []
    if pos + 2 <= len(body):
        ext_total = _u16(body, pos); pos += 2
        end = min(len(body), pos + ext_total)
        while pos + 4 <= end:
            etype = _u16(body, pos); elen = _u16(body, pos + 2); pos += 4
            edata = body[pos:pos + elen]; pos += elen
            extensions.append((etype, edata))
    return {
        "legacy_version": legacy_version,
        "random": random,
        "session_id": session_id,
        "ciphers": ciphers,
        "extensions": extensions,
    }


def parse_server_hello(body: bytes) -> dict:
    if len(body) < 38:
        raise ValueError("short ServerHello")
    pos = 0
    version = _u16(body, pos); pos += 2
    random = body[pos:pos + 32]; pos += 32
    sid_len = body[pos]; pos += 1
    session_id = body[pos:pos + sid_len]; pos += sid_len
    cipher = _u16(body, pos); pos += 2
    compression = body[pos]; pos += 1
    extensions = []
    if pos + 2 <= len(body):
        ext_total = _u16(body, pos); pos += 2
        end = min(len(body), pos + ext_total)
        while pos + 4 <= end:
            etype = _u16(body, pos); elen = _u16(body, pos + 2); pos += 4
            edata = body[pos:pos + elen]; pos += elen
            extensions.append((etype, edata))
    return {
        "version": version,
        "random": random,
        "session_id": session_id,
        "cipher": cipher,
        "compression": compression,
        "extensions": extensions,
    }


def _ext_map(extensions: list[tuple[int, bytes]]) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    for etype, data in extensions:
        out.setdefault(etype, data)
    return out


def _parse_sni(data: bytes) -> tuple[bool, int]:
    if len(data) < 2:
        return False, 0
    total = _u16(data, 0)
    pos = 2
    end = min(len(data), 2 + total)
    while pos + 3 <= end:
        ntype = data[pos]
        nlen = _u16(data, pos + 1)
        pos += 3
        name = data[pos:pos + nlen]
        pos += nlen
        if ntype == 0:
            return True, len(name)
    return False, 0


def _parse_alpn(data: bytes) -> str:
    if len(data) < 2:
        return ""
    total = _u16(data, 0)
    pos = 2
    end = min(len(data), 2 + total)
    if pos >= end:
        return ""
    n = data[pos]
    proto = data[pos + 1:pos + 1 + n]
    try:
        return proto.decode("ascii", "replace")
    except Exception:
        return ""


def _parse_supported_versions(data: bytes) -> list[int]:
    if not data:
        return []
    # ClientHello: 1-byte list length followed by 2-byte versions.
    if len(data) >= 3 and data[0] == len(data) - 1:
        n = data[0]
        return [_u16(data, 1 + i) for i in range(0, n, 2) if 1 + i + 2 <= len(data)]
    # ServerHello: exactly one 2-byte version.
    if len(data) >= 2:
        return [_u16(data, 0)]
    return []


def _parse_groups(data: bytes) -> list[int]:
    if len(data) < 2:
        return []
    n = _u16(data, 0)
    return [_u16(data, 2 + i) for i in range(0, n, 2) if 2 + i + 2 <= len(data)]


def _parse_point_formats(data: bytes) -> list[int]:
    if not data:
        return []
    n = data[0]
    return list(data[1:1 + n])


def _parse_sigalgs(data: bytes) -> list[int]:
    if len(data) < 2:
        return []
    n = _u16(data, 0)
    return [_u16(data, 2 + i) for i in range(0, n, 2) if 2 + i + 2 <= len(data)]


def _version_name(v: int) -> str:
    return {
        0x0304: "1.3", 0x0303: "1.2", 0x0302: "1.1", 0x0301: "1.0",
        0x0300: "3.0", 0x0002: "2.0",
    }.get(v, f"0x{v:04x}")


def _ja3a(version: int, ciphers: list[int], extensions: list[int], groups: list[int], points: list[int]) -> str:
    def join(vals: Iterable[int]) -> str:
        return ",".join(str(v) for v in vals if v not in GREASE)
    s = "-".join([str(version), join(ciphers), join(extensions), join(groups), join(points)])
    return hashlib.md5(s.encode()).hexdigest()


def _ja4a(transport: str, version: int, sni: bool, ciphers: list[int], extensions: list[int], alpn: str) -> str:
    v = _version_name(version).replace(".", "")
    if version == 0x0304:
        v = "13"
    elif version == 0x0303:
        v = "12"
    elif version == 0x0302:
        v = "11"
    elif version == 0x0301:
        v = "10"
    elif version == 0x0300:
        v = "s3"
    else:
        v = "00"
    cs = [c for c in ciphers if c not in GREASE]
    ex = [e for e in extensions if e not in GREASE]
    if alpn:
        a = alpn[0] + alpn[-1]
        if not (a[0].isalnum() and a[1].isalnum()):
            b = alpn.encode("utf-8", "replace")
            a = f"{b[0]:02x}"[0] + f"{b[-1]:02x}"[-1]
    else:
        a = "00"
    return f"{transport}{v}{'d' if sni else 'i'}{min(len(cs), 99):02d}{min(len(ex), 99):02d}{a}"


def ja4_from_hello(hello: dict, transport: str = "t") -> tuple[str, str, str]:
    exts = hello.get("extensions", [])
    emap = _ext_map(exts)
    sni_present, _ = _parse_sni(emap.get(0x0000, b"")) if 0x0000 in emap else (False, 0)
    alpn = _parse_alpn(emap.get(0x0010, b"")) if 0x0010 in emap else ""
    versions = _parse_supported_versions(emap.get(0x002b, b""))
    version = max([v for v in versions if v not in GREASE], default=hello.get("legacy_version", 0))
    ciphers = hello.get("ciphers", [])
    ext_types = [e for e, _ in exts]
    sigalgs = _parse_sigalgs(emap.get(0x000d, b"")) if 0x000d in emap else []

    cs = [c for c in ciphers if c not in GREASE]
    if cs:
        b = hashlib.sha256(",".join(sorted(f"{c:04x}" for c in cs)).encode()).hexdigest()[:12]
    else:
        b = "000000000000"
    cexts = sorted(f"{e:04x}" for e in ext_types if e not in GREASE and e not in (0x0000, 0x0010))
    s = ",".join(cexts)
    sigalgs = [v for v in sigalgs if v not in GREASE]
    if sigalgs:
        s += "_" + ",".join(f"{v:04x}" for v in sigalgs)
    if cexts:
        c = hashlib.sha256(s.encode()).hexdigest()[:12]
    else:
        c = "000000000000"
    a = _ja4a(transport, version, sni_present, ciphers, ext_types, alpn)
    return f"{a}_{b}_{c}", alpn, _version_name(version)


def parse_tls(payloads: Iterable[bytes]) -> TLSSummary:
    data = b"".join(p for p in payloads if p)
    summary = TLSSummary()
    records = split_records(data)
    if not records:
        summary.parse_error = "no_tls_records"
        return summary
    summary.record_lengths = [len(body) for _, _, body in records[:32]]
    summary.handshake_record_count = sum(1 for ctype, _, _ in records if ctype == 22)
    summary.app_record_count = sum(1 for ctype, _, _ in records if ctype == 23)

    handshake = b"".join(body for ctype, _, body in records if ctype == 22)
    pos = 0
    client_hello = None
    server_hello = None
    while pos + 4 <= len(handshake):
        htype = handshake[pos]
        hlen = _u24(handshake, pos + 1)
        body = handshake[pos + 4:pos + 4 + hlen]
        if len(body) < hlen:
            break
        if htype == 1 and client_hello is None:
            try:
                client_hello = parse_client_hello(body)
                summary.client_hello_len = len(body) + 4
                summary.client_random_present = True
            except ValueError as exc:
                summary.parse_error = f"client_hello: {exc}"
        elif htype == 2 and server_hello is None:
            try:
                server_hello = parse_server_hello(body)
                summary.server_hello_len = len(body) + 4
                summary.server_random_present = True
                summary.server_cipher = f"{server_hello['cipher']:04x}"
            except ValueError as exc:
                summary.parse_error = f"server_hello: {exc}"
        pos += 4 + hlen

    if client_hello:
        emap = _ext_map(client_hello["extensions"])
        ext_types = [e for e, _ in client_hello["extensions"]]
        versions = _parse_supported_versions(emap.get(0x002b, b""))
        version = max([v for v in versions if v not in GREASE], default=client_hello["legacy_version"])
        groups = _parse_groups(emap.get(0x000a, b"")) if 0x000a in emap else []
        points = _parse_point_formats(emap.get(0x000b, b"")) if 0x000b in emap else []
        alpn = _parse_alpn(emap.get(0x0010, b"")) if 0x0010 in emap else ""
        sni_present, sni_len = _parse_sni(emap.get(0x0000, b"")) if 0x0000 in emap else (False, 0)
        summary.tls_version = _version_name(version)
        summary.cipher_count = len([c for c in client_hello["ciphers"] if c not in GREASE])
        summary.extension_count = len([e for e in ext_types if e not in GREASE])
        summary.alpn = alpn
        summary.sni_present = sni_present
        summary.sni_len = sni_len
        summary.ja3 = _ja3a(
            client_hello["legacy_version"], client_hello["ciphers"], ext_types, groups, points
        )
        summary.ja4, _, _ = ja4_from_hello(client_hello, "t")
        if server_hello:
            smap = _ext_map(server_hello["extensions"])
            summary.server_alpn = _parse_alpn(smap.get(0x0010, b"")) if 0x0010 in smap else ""
    elif server_hello and not summary.parse_error:
        summary.parse_error = "no_client_hello"
    return summary
