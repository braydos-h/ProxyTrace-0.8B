"""Flow reconstruction and pcap reading."""
from __future__ import annotations

import dpkt

from proxytrace.flows.pcap import candidate_flows, read_packets, reconstruct_flows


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
