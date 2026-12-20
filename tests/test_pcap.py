"""Flow reconstruction and pcap reading."""
from __future__ import annotations

import dpkt

from proxytrace.flows.pcap import candidate_flows, read_packets, reconstruct_flows
from tests.conftest import CLIENT_IP, SERVER_IP, tcp_packet, write_pcap


def test_read_packets_parses_tcp_and_udp(tls_pcap):
    pkts = list(read_packets(tls_pcap))
    assert len(pkts) == 9
    tcp = [p for p in pkts if p.proto == 6]
    udp = [p for p in pkts if p.proto == 17]
    assert len(tcp) == 8 and len(udp) == 1
    syn = tcp[0]
    assert syn.flags & dpkt.tcp.TH_SYN
    assert syn.opts.get("mss") == 1460


def test_reconstruct_flows_splits_bidirectional(tls_pcap):
    flows = reconstruct_flows(tls_pcap)
    assert len(flows) == 2
    tls = next(f for f in flows if f.proto == 6)
    assert tls.client[1] == 51000 and tls.server[1] == 443
    assert [p.direction for p in tls.packets[:2]] == [1, -1]
    assert tls.seen_syn and tls.closed


def test_candidate_flows_drops_dns(tls_pcap):
    flows = candidate_flows(reconstruct_flows(tls_pcap))
    assert len(flows) == 1
    assert flows[0].server[1] == 443


def test_candidate_flows_keeps_websocket_port(tmp_path):
    path = tmp_path / "ws.pcap"
    write_pcap(path, [
        tcp_packet(CLIENT_IP, 51001, SERVER_IP, 8080, 1, 0, dpkt.tcp.TH_SYN, ts=0.0),
        tcp_packet(SERVER_IP, 8080, CLIENT_IP, 51001, 1, 1, dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, ts=0.01),
        tcp_packet(CLIENT_IP, 51001, SERVER_IP, 8080, 2, 1, dpkt.tcp.TH_ACK, data=b"GET / HTTP/1.1\r\n", ts=0.02),
    ])
    flows = candidate_flows(reconstruct_flows(path))
    assert len(flows) == 1 and flows[0].server[1] == 8080
    assert candidate_flows(reconstruct_flows(path), service_ports=(443,)) == []
