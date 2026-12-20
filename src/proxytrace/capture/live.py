"""Passive packet sources: live raw socket or pcap replay.

`LiveSocketSource` needs root (``CAP_NET_RAW``); it opens an ``AF_PACKET``
socket and hands raw frames to the caller. `PcapReplaySource` reads a capture
file and is what tests and offline runs use. Neither sends traffic.
"""
from __future__ import annotations

import socket
import time
from collections.abc import Iterator
from dataclasses import dataclass

import dpkt


class PermissionDenied(PermissionError):
    """Raised when live capture is requested without the needed capability."""


@dataclass
class PcapReplaySource:
    path: str
    realtime: bool = False  # if True, sleep between packets by capture timestamp

    def packets(self) -> Iterator[tuple[float, bytes]]:
        with open(self.path, "rb") as fh:
            magic = fh.read(4)
            fh.seek(0)
            reader = dpkt.pcapng.Reader(fh) if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader(fh)
            for ts, buf in reader:
                yield float(ts), buf


@dataclass
class LiveSocketSource:
    interface: str = "eth0"
    snaplen: int = 262_144
    promisc: bool = True
    timeout_s: float = 1.0

    def packets(self) -> Iterator[tuple[float, bytes]]:
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        except PermissionError as exc:
            raise PermissionDenied(
                "live capture needs CAP_NET_RAW (run as root or grant the capability); "
                "use PcapReplaySource for offline work"
            ) from exc
        except AttributeError as exc:
            raise PermissionDenied("AF_PACKET is only available on Linux") from exc
        try:
            sock.bind((self.interface, 0))
            sock.settimeout(self.timeout_s)
            while True:
                try:
                    data, _addr = sock.recvfrom(self.snaplen)
                except TimeoutError:
                    continue
                yield time.time(), data
        finally:
            sock.close()
