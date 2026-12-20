"""Feature extraction from flows."""
from __future__ import annotations

import json

from proxytrace.features.extract import extract_pcap, flatten_record, stats


def test_stats_empty_and_values():
    empty = stats([])
    assert empty["n"] == 0 and empty["mean"] is None
    s = stats([1.0, 2.0, 3.0])
    assert s["n"] == 3
    assert s["min"] == 1.0 and s["max"] == 3.0
    assert s["q50"] == 2.0


def test_extract_pcap_records(tls_pcap):
    records = extract_pcap(tls_pcap, label="benign", experiment_id="unit")
    assert len(records) == 1
    rec = records[0]
    assert rec["label"] == "benign"
    assert rec["experiment_id"] == "unit"
    assert rec["handshake_complete"]
    assert rec["tls"]["client_hello_len"] > 0
    assert rec["tls"]["ja3"]
    assert rec["missing"] == []


def test_flatten_record_is_tabular(tls_pcap):
    rec = extract_pcap(tls_pcap, label="benign", experiment_id="unit")[0]
    flat = flatten_record(rec)
    assert flat["tls_ja3"] == rec["tls"]["ja3"]
    assert json.loads(flat["sequence_json"])[0]["dir"] == 1
    assert flat["tcp_mss"] == 1460
    assert any(k.startswith("early_first10_") for k in flat)
