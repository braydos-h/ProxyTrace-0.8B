"""Bounded ring buffer for recent packets.

A live sensor must never grow without limit. The ring keeps the most recent
packets under both a packet-count and a byte budget, counts what it dropped,
and can dump its contents as a valid pcap for offline inspection.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field


@dataclass
class RingStats:
    packets_seen: int = 0
    packets_dropped: int = 0
    bytes_dropped: int = 0


@dataclass
class PacketRing:
    max_packets: int = 100_000
    max_bytes: int = 256 * 1024 * 1024
    _items: deque = field(default_factory=deque)
    _bytes: int = 0
    stats: RingStats = field(default_factory=RingStats)

    def __post_init__(self) -> None:
        if self.max_packets <= 0 or self.max_bytes <= 0:
            raise ValueError("max_packets and max_bytes must be positive")

    def append(self, ts: float, data: bytes) -> None:
        self.stats.packets_seen += 1
        self._items.append((ts, data))
        self._bytes += len(data)
        while self._items and (len(self._items) > self.max_packets or self._bytes > self.max_bytes):
            _, old = self._items.popleft()
            self._bytes -= len(old)
            self.stats.packets_dropped += 1
            self.stats.bytes_dropped += len(old)

    def __len__(self) -> int:
        return len(self._items)

    @property
    def nbytes(self) -> int:
        return self._bytes

    def snapshot(self) -> list[tuple[float, bytes]]:
        return list(self._items)

    def write_pcap(self, path) -> int:
        """Write the retained packets as a pcap; returns the packet count."""
        import dpkt

        with open(path, "wb") as fh:
            writer = dpkt.pcap.Writer(fh)
            for ts, data in self._items:
                writer.writepkt(data, ts=ts)
        return len(self._items)

    def stats_dict(self) -> dict:
        return {
            "packets_seen": self.stats.packets_seen,
            "packets_retained": len(self._items),
            "packets_dropped": self.stats.packets_dropped,
            "bytes_retained": self._bytes,
            "bytes_dropped": self.stats.bytes_dropped,
            "max_packets": self.max_packets,
            "max_bytes": self.max_bytes,
        }
