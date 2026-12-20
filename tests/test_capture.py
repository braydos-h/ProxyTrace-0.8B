"""Ring buffer and packet sources."""
from __future__ import annotations

import pytest

from proxytrace.capture.live import PcapReplaySource, PermissionDenied
from proxytrace.capture.ring import PacketRing


def test_ring_bounds_packets():
    ring = PacketRing(max_packets=3, max_bytes=1 << 20)
    for i in range(5):
        ring.append(float(i), b"x" * 10)
    assert len(ring) == 3
    assert [ts for ts, _ in ring.snapshot()] == [2.0, 3.0, 4.0]
    assert ring.stats.packets_seen == 5
    assert ring.stats.packets_dropped == 2
    assert ring.nbytes == 30


def test_ring_bounds_bytes():
    ring = PacketRing(max_packets=100, max_bytes=25)
    ring.append(0.0, b"x" * 10)
    ring.append(1.0, b"x" * 10)
    ring.append(2.0, b"x" * 10)
    assert len(ring) == 2
    assert ring.nbytes == 20
    assert ring.stats.bytes_dropped == 10


def test_ring_write_pcap_roundtrip(tmp_path, tls_pcap):
    ring = PacketRing()
    src = PcapReplaySource(str(tls_pcap))
    for ts, data in src.packets():
        ring.append(ts, data)
    out = tmp_path / "ring.pcap"
    assert ring.write_pcap(out) == 9
    again = list(PcapReplaySource(str(out)).packets())
    assert len(again) == 9
    assert ring.stats_dict()["packets_retained"] == 9


def test_ring_rejects_bad_config():
    with pytest.raises(ValueError):
        PacketRing(max_packets=0)
    with pytest.raises(ValueError):
        PacketRing(max_bytes=0)


def test_live_source_is_passive_or_refuses():
    # Without CAP_NET_RAW the source must fail loudly rather than silently.
    from proxytrace.capture.live import LiveSocketSource

    if __import__("os").geteuid() == 0:
        pytest.skip("running as root: live capture would block")
    with pytest.raises(PermissionDenied):
        next(LiveSocketSource(interface="lo").packets())
