"""pcap reading and bidirectional flow reconstruction (no payload decryption)."""
from __future__ import annotations

import socket
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import dpkt


@dataclass
class Pkt:
    ts: float
    direction: int  # +1 client -> server, -1 server -> client
    wire_len: int
    payload_len: int
    payload: bytes
    flags: int
    seq: int
    ack: int
    win: int
    opts: dict


@dataclass
class Flow:
    flow_id: int
    proto: int
    client: tuple[str, int]
    server: tuple[str, int]
    packets: list[Pkt] = field(default_factory=list)
    seen_syn: bool = False
    closed: bool = False


@dataclass
class ParsedPacket:
    ts: float
    src: tuple[str, int]
    dst: tuple[str, int]
    proto: int
    wire_len: int
    payload: bytes
    flags: int
    seq: int
    ack: int
    win: int
    opts: dict


def _parse_opts(opts: list[tuple[int, bytes]]) -> dict:
    out: dict[str, int | bool] = {}
    for kind, data in opts or []:
        if kind == 0:
            break
        if kind == 2 and len(data) == 2:
            out["mss"] = int.from_bytes(data, "big")
        elif kind == 3 and len(data) == 1:
            out["wscale"] = data[0]
        elif kind == 4:
            out["sack_permitted"] = True
        elif kind == 5:
            out["sack"] = True
        elif kind == 8 and len(data) == 8:
            out["tsval"] = int.from_bytes(data[:4], "big")
            out["tsecr"] = int.from_bytes(data[4:], "big")
    return out


def _ip_addr(raw: bytes) -> str:
    if len(raw) == 4:
        return socket.inet_ntop(socket.AF_INET, raw)
    return socket.inet_ntop(socket.AF_INET6, raw)


def read_packets(path: str | Path) -> Iterator[ParsedPacket]:
    with open(path, "rb") as fh:
        magic = fh.read(4)
        fh.seek(0)
        if magic == b"\x0a\x0d\x0d\x0a":
            reader = dpkt.pcapng.Reader(fh)
        else:
            reader = dpkt.pcap.Reader(fh)
        for ts, buf in reader:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                ip = eth.data
                if isinstance(ip, dpkt.ethernet.VLANtag8021Q):
                    ip = ip.data
                if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                    continue
                if isinstance(ip, dpkt.ip.IP):
                    src_ip = _ip_addr(ip.src)
                    dst_ip = _ip_addr(ip.dst)
                    wire_len = int(ip.len)
                    proto = ip.p
                else:
                    src_ip = _ip_addr(ip.src)
                    dst_ip = _ip_addr(ip.dst)
                    wire_len = int(ip.plen) + 40
                    proto = ip.nxt
                if proto == 6:
                    tcp = ip.data
                    if not isinstance(tcp, dpkt.tcp.TCP):
                        continue
                    payload = bytes(tcp.data)
                    raw_opts = tcp.opts
                    if isinstance(raw_opts, (bytes, bytearray)):
                        try:
                            raw_opts = dpkt.tcp.parse_opts(raw_opts)
                        except Exception:
                            raw_opts = []
                    yield ParsedPacket(
                        ts=ts,
                        src=(src_ip, int(tcp.sport)),
                        dst=(dst_ip, int(tcp.dport)),
                        proto=6,
                        wire_len=wire_len,
                        payload=payload,
                        flags=int(tcp.flags),
                        seq=int(tcp.seq),
                        ack=int(tcp.ack),
                        win=int(tcp.win),
                        opts=_parse_opts(raw_opts),
                    )
                elif proto == 17:
                    udp = ip.data
                    if not isinstance(udp, dpkt.udp.UDP):
                        continue
                    yield ParsedPacket(
                        ts=ts,
                        src=(src_ip, int(udp.sport)),
                        dst=(dst_ip, int(udp.dport)),
                        proto=17,
                        wire_len=wire_len,
                        payload=bytes(udp.data),
                        flags=0,
                        seq=0,
                        ack=0,
                        win=0,
                        opts={},
                    )
            except Exception:
                continue


def _key(pkt: ParsedPacket) -> tuple:
    return (pkt.proto, tuple(sorted((pkt.src, pkt.dst))))


def reconstruct_flows(
    path: str | Path,
    client_hint: tuple[str, int] | None = None,
    idle_timeout: float = 120.0,
) -> list[Flow]:
    flows: list[Flow] = []
    current: dict[tuple, Flow] = {}
    next_id = 0
    for pkt in read_packets(path):
        key = _key(pkt)
        flow = current.get(key)
        syn = bool(pkt.proto == 6 and pkt.flags & dpkt.tcp.TH_SYN and not pkt.flags & dpkt.tcp.TH_ACK)
        if flow is not None:
            if pkt.ts - flow.packets[-1].ts > idle_timeout or (syn and flow.seen_syn):
                flow.closed = True
                flow = None
        if flow is None:
            # Orientation: SYN without ACK is authoritative; otherwise use the hint.
            if syn:
                client, server = pkt.src, pkt.dst
            elif pkt.proto == 17:
                client, server = (client_hint, pkt.dst) if client_hint and pkt.src == client_hint else (pkt.src, pkt.dst)
            elif client_hint and pkt.src == client_hint:
                client, server = pkt.src, pkt.dst
            elif client_hint and pkt.dst == client_hint:
                client, server = pkt.dst, pkt.src
            else:
                # Last resort: the higher ephemeral port is the client.
                client, server = (pkt.src, pkt.dst) if pkt.src[1] >= pkt.dst[1] else (pkt.dst, pkt.src)
            flow = Flow(flow_id=next_id, proto=pkt.proto, client=client, server=server)
            next_id += 1
            flows.append(flow)
            current[key] = flow
        direction = 1 if pkt.src == flow.client else -1
        flow.packets.append(
            Pkt(
                ts=pkt.ts,
                direction=direction,
                wire_len=pkt.wire_len,
                payload_len=len(pkt.payload),
                payload=pkt.payload,
                flags=pkt.flags,
                seq=pkt.seq,
                ack=pkt.ack,
                win=pkt.win,
                opts=pkt.opts,
            )
        )
        if pkt.proto == 6 and pkt.flags & dpkt.tcp.TH_SYN:
            flow.seen_syn = True
        if pkt.proto == 6 and (pkt.flags & dpkt.tcp.TH_FIN or pkt.flags & dpkt.tcp.TH_RST):
            flow.closed = True
    return flows


def candidate_flows(flows: list[Flow], service_ports: tuple[int, ...] = (443, 22, 8080)) -> list[Flow]:
    """Keep TLS/SSH/WebSocket flows; drop DNS and unrelated control traffic.

    ``service_ports`` is the TCP/UDP port set the detector cares about. 8080 is
    the dedicated WebSocket port used by the negative-traffic captures.
    """
    out = []
    for f in flows:
        if not f.packets:
            continue
        sport, dport = f.server[1], f.client[1]
        if 53 in (sport, dport):
            continue
        if f.proto == 6 and service_ports and set(service_ports) & {f.server[1], f.client[1]}:
            out.append(f)
        elif f.proto == 17 and 443 in (f.server[1], f.client[1]):
            out.append(f)
    return out
