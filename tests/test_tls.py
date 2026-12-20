"""TLS record and ClientHello parsing (JA3/JA4)."""
from __future__ import annotations

from proxytrace.features.tls import ja4_from_hello, parse_client_hello, parse_tls, split_records
from tests.conftest import client_hello, server_hello


def test_split_records():
    data = client_hello() + server_hello()
    records = split_records(data)
    assert len(records) == 2
    assert records[0][0] == 22 and records[1][0] == 22


def test_parse_client_hello_fields():
    rec = split_records(client_hello())[0]
    # Skip the 4-byte handshake header.
    hello = parse_client_hello(rec[2][4:])
    assert hello["legacy_version"] == 0x0303
    assert len(hello["session_id"]) == 32
    assert 0x1301 in hello["ciphers"]


def test_parse_tls_summary():
    summary = parse_tls([client_hello(), server_hello()])
    assert summary.client_hello_len > 0
    assert summary.server_hello_len > 0
    assert summary.sni_present and summary.sni_len == len("example.com")
    assert summary.alpn == "h2"
    assert summary.tls_version == "1.3"
    assert summary.ja3 and summary.ja4.startswith("t13d")
    assert summary.parse_error == ""


def test_parse_tls_on_garbage():
    summary = parse_tls([b"\x00\x01\x02"])
    assert summary.client_hello_len == 0
    assert summary.parse_error == "no_tls_records"


def test_ja4_is_deterministic():
    rec = split_records(client_hello())[0]
    hello = parse_client_hello(rec[2][4:])
    first = ja4_from_hello(hello)
    second = ja4_from_hello(hello)
    assert first == second
    assert first[0].startswith("t13d")
