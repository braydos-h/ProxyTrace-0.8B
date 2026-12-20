"""Shared fixtures: synthetic pcaps and TLS handshake bytes.

Everything is generated in-process; no captured traffic is stored in the repo.
"""
from __future__ import annotations

import socket
import sys
from pathlib import Path

import dpkt
import pytest

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT / "src", ROOT / "training"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

CLIENT_IP = "10.0.0.10"
SERVER_IP = "10.0.0.20"
CLIENT_PORT = 51000
SERVER_PORT = 443


def tcp_packet(
    src: str,
    sport: int,
    dst: str,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    data: bytes = b"",
    ts: float = 0.0,
) -> tuple[float, bytes]:
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags, data=data)
    tcp.win = 64240
    tcp.opts = b"\x02\x04\x05\xb4"  # MSS 1460
    tcp.off = 6  # 5 words + one option word
    ip = dpkt.ip.IP(
        src=socket.inet_aton(src),
        dst=socket.inet_aton(dst),
        p=dpkt.ip.IP_PROTO_TCP,
        data=tcp,
    )
    eth = dpkt.ethernet.Ethernet(
        src=b"\x02\x00\x00\x00\x00\x01",
        dst=b"\x02\x00\x00\x00\x00\x02",
        type=dpkt.ethernet.ETH_TYPE_IP,
        data=ip,
    )
    return ts, bytes(eth)


def udp_packet(src: str, sport: int, dst: str, dport: int, data: bytes, ts: float = 0.0):
    udp = dpkt.udp.UDP(sport=sport, dport=dport, data=data)
    ip = dpkt.ip.IP(
        src=socket.inet_aton(src),
        dst=socket.inet_aton(dst),
        p=dpkt.ip.IP_PROTO_UDP,
        data=udp,
    )
    eth = dpkt.ethernet.Ethernet(
        src=b"\x02\x00\x00\x00\x00\x01",
        dst=b"\x02\x00\x00\x00\x00\x02",
        type=dpkt.ethernet.ETH_TYPE_IP,
        data=ip,
    )
    return ts, bytes(eth)


def write_pcap(path, packets) -> None:
    with open(path, "wb") as fh:
        writer = dpkt.pcap.Writer(fh)
        for ts, buf in packets:
            writer.writepkt(buf, ts=ts)


def client_hello(sni: str = "example.com", alpn: bytes = b"h2") -> bytes:
    """A minimal but well-formed TLS 1.3 ClientHello record."""
    ext = b""
    name = sni.encode()
    server_name = b"\x00" + len(name).to_bytes(2, "big") + name
    sni_data = len(server_name).to_bytes(2, "big") + server_name
    ext += (0).to_bytes(2, "big") + len(sni_data).to_bytes(2, "big") + sni_data

    alpn_list = len(alpn).to_bytes(1, "big") + alpn
    alpn_data = len(alpn_list).to_bytes(2, "big") + alpn_list
    ext += (16).to_bytes(2, "big") + len(alpn_data).to_bytes(2, "big") + alpn_data

    sv = b"\x02\x03\x04"
    ext += (43).to_bytes(2, "big") + len(sv).to_bytes(2, "big") + sv

    groups = b"\x00\x04\x00\x1d\x00\x17"
    ext += (10).to_bytes(2, "big") + len(groups).to_bytes(2, "big") + groups

    pf = b"\x01\x00"
    ext += (11).to_bytes(2, "big") + len(pf).to_bytes(2, "big") + pf

    body = b"\x03\x03" + bytes(range(32)) + b"\x20" + bytes(32)
    ciphers = b"\x13\x01\x13\x02\xc0\x2b"
    body += len(ciphers).to_bytes(2, "big") + ciphers
    body += b"\x01\x00"
    body += len(ext).to_bytes(2, "big") + ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def server_hello() -> bytes:
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x13\x01" + b"\x00"
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(hs).to_bytes(2, "big") + hs


@pytest.fixture()
def tls_pcap(tmp_path):
    """One TLS flow to :443 (with ClientHello/ServerHello) and one DNS flow."""
    path = tmp_path / "sample.pcap"
    hello = client_hello()
    shello = server_hello()
    cdata = b"\x17\x03\x03\x00\x10" + b"x" * 16
    sdata = b"\x17\x03\x03\x00\x10" + b"y" * 16
    cnext = 1001 + len(hello)
    snext = 2001 + len(shello)
    pkts = [
        tcp_packet(CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT, 1000, 0, dpkt.tcp.TH_SYN, ts=0.00),
        tcp_packet(SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT, 2000, 1001, dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, ts=0.001),
        tcp_packet(CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT, 1001, 2001, dpkt.tcp.TH_ACK, ts=0.002),
        tcp_packet(CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT, 1001, 2001, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, data=hello, ts=0.003),
        tcp_packet(SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT, 2001, cnext, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, data=shello, ts=0.004),
        tcp_packet(CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT, cnext, snext, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, data=cdata, ts=0.005),
        tcp_packet(SERVER_IP, SERVER_PORT, CLIENT_IP, CLIENT_PORT, snext, cnext + len(cdata), dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, data=sdata, ts=0.006),
        tcp_packet(CLIENT_IP, CLIENT_PORT, SERVER_IP, SERVER_PORT, cnext + len(cdata), snext + len(sdata), dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK, ts=0.007),
        udp_packet(CLIENT_IP, 53000, "10.0.0.53", 53, b"\x00\x01" + b"\x00" * 20, ts=0.008),
    ]
    write_pcap(path, pkts)
    return path
