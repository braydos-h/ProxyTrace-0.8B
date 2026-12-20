"""Bounded flow table with early decisions."""
from __future__ import annotations

import dpkt
import pytest

from proxytrace.flows.pcap import read_packets
from proxytrace.flows.table import FlowTable
from tests.conftest import CLIENT_IP, CLIENT_PORT, SERVER_IP, tcp_packet, write_pcap


def test_early_and_closed_decisions(tls_pcap):
    table = FlowTable(early_packets=3)
    reasons = []
    for pkt in read_packets(tls_pcap):
        reasons.extend(reason for _entry, reason in table.add(pkt))
    reasons.extend(reason for _entry, reason in table.drain())
    assert reasons.count("early") == 1  # the TCP flow reaches 3 packets; the 1-packet UDP flow does not
    assert reasons.count("closed") == 2
    snap = table.snapshot()
    assert snap["flows_seen"] == 2
    assert snap["early_decisions"] == 1
    assert snap["closed_decisions"] == 2
    assert snap["active_flows"] == 0


def test_one_early_decision_per_flow(tls_pcap):
    table = FlowTable(early_packets=2)
    early_ids = []
    for pkt in read_packets(tls_pcap):
        for entry, reason in table.add(pkt):
            if reason == "early":
                early_ids.append(entry.flow.flow_id)
    assert len(early_ids) == len(set(early_ids))


def test_early_by_time(tmp_path):
    path = tmp_path / "time.pcap"
    write_pcap(path, [
        tcp_packet(CLIENT_IP, CLIENT_PORT, SERVER_IP, 443, 1, 0, dpkt.tcp.TH_SYN, ts=0.0),
        tcp_packet(CLIENT_IP, CLIENT_PORT, SERVER_IP, 443, 2, 1, dpkt.tcp.TH_ACK, ts=1.5),
    ])
    table = FlowTable(early_packets=100, early_ms=1000.0)
    reasons = []
    for pkt in read_packets(path):
        reasons.extend(reason for _e, reason in table.add(pkt))
    assert reasons == ["early"]


def test_lru_eviction_is_bounded(tmp_path):
    path = tmp_path / "many.pcap"
    pkts = []
    for i in range(5):
        pkts.append(tcp_packet(CLIENT_IP, 50000 + i, SERVER_IP, 443, 1, 0, dpkt.tcp.TH_SYN, ts=float(i)))
        pkts.append(tcp_packet(CLIENT_IP, 50000 + i, SERVER_IP, 443, 2, 1, dpkt.tcp.TH_ACK, ts=float(i) + 0.1))
    write_pcap(path, pkts)
    table = FlowTable(max_flows=2, early_packets=100)
    for pkt in read_packets(path):
        table.add(pkt)
    snap = table.snapshot()
    assert snap["active_flows"] == 2
    assert snap["flows_evicted"] == 3
    assert snap["max_flows_observed"] == 2


def test_idle_timeout_closes_flow(tmp_path):
    path = tmp_path / "idle.pcap"
    write_pcap(path, [
        tcp_packet(CLIENT_IP, CLIENT_PORT, SERVER_IP, 443, 1, 0, dpkt.tcp.TH_SYN, ts=0.0),
        tcp_packet(CLIENT_IP, CLIENT_PORT, SERVER_IP, 443, 2, 1, dpkt.tcp.TH_ACK, ts=200.0),
    ])
    table = FlowTable(idle_timeout=120.0, early_packets=100)
    reasons = []
    for pkt in read_packets(path):
        reasons.extend(reason for _e, reason in table.add(pkt))
    assert "closed" in reasons
    assert table.snapshot()["flows_seen"] == 2


def test_rejects_bad_config():
    with pytest.raises(ValueError):
        FlowTable(max_flows=0)
    with pytest.raises(ValueError):
        FlowTable(early_packets=0)
