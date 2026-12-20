"""Flow-card serialisation for the System 1 model."""
from __future__ import annotations

import pytest

from proxytrace.features.prompt import PROMPT_VARIANTS, flow_to_text

ROW = {
    "duration_ms": 123.0,
    "packets": 24,
    "bytes_up": 2000,
    "bytes_down": 30000,
    "packets_up": 10,
    "packets_down": 14,
    "size_up_mean": 200.0,
    "size_down_mean": 1400.0,
    "iat_ms_mean": 5.0,
    "iat_ms_q90": 20.0,
    "burst_count": 6,
    "direction_changes": 5,
    "tcp_syn_rtt_ms": 0.63,
    "tcp_mss": 1460,
    "tcp_wscale": 7,
    "flag_psh": 8,
    "tls_tls_version": "1.3",
    "tls_client_hello_len": 517,
    "tls_cipher_count": 15,
    "tls_extension_count": 16,
    "tls_alpn": "h2",
    "tls_sni_present": True,
    "tls_record_count": 3,
    "tls_record_max": 1200,
    "early_first10_packets": 10,
    "early_first10_bytes_up": 1200,
    "early_first10_bytes_down": 9000,
    "early_first1000ms_packets": 20,
    "sequence_json": [{"dir": 1, "size": 517, "dt_ms": 0.0}, {"dir": -1, "size": 1200, "dt_ms": 1.2}],
}


def test_full_variant_contains_timing():
    text = flow_to_text(ROW, variant="full")
    assert "syn_rtt_ms=0.630" in text
    assert "iat_mean_ms=5.00" in text
    assert "SEQ U517:0.0 D1200:1.2" in text


def test_no_timing_variant_drops_timing():
    text = flow_to_text(ROW, variant="no_timing")
    assert "syn_rtt" not in text
    assert "iat_" not in text
    assert "duration_ms=123" in text
    assert "SEQ U517 D1200" in text


def test_no_time_variant_drops_duration():
    text = flow_to_text(ROW, variant="no_time")
    assert "duration_ms" not in text
    assert "packets=24" in text


def test_identity_fields_never_rendered():
    row = dict(ROW, client_ip="10.0.0.10", server_ip="10.0.0.20", server_port=443,
               tls_sni="example.com")
    text = flow_to_text(row, variant="full")
    assert "10.0.0" not in text
    assert "example.com" not in text


def test_unknown_variant_rejected():
    with pytest.raises(ValueError):
        flow_to_text(ROW, variant="bogus")
    assert set(PROMPT_VARIANTS) == {"full", "no_timing", "no_time"}
