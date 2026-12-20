"""Bounded bidirectional flow table with early decisions.

Unlike :func:`proxytrace.flows.pcap.reconstruct_flows`, which reads a whole
capture into memory, this table is designed for a live sensor:

* at most ``max_flows`` flows are tracked; the least recently active flow is
  evicted first and evictions are counted;
* a flow is handed to the decision callback as soon as it has seen
  ``early_packets`` packets **or** has been open for ``early_ms`` milliseconds
  (or when it closes), so a decision never waits for the capture to end;
* each flow is emitted at most once for an early decision and once more when
  it closes, so callers can de-duplicate by ``(flow_id, ready)``.

The table only stores passive metadata; payloads are kept for TLS parsing of
the handshake but are never interpreted beyond that.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field

import dpkt

from proxytrace.flows.pcap import Flow, ParsedPacket, Pkt


@dataclass
class FlowEntry:
    flow: Flow
    first_ts: float
    last_ts: float
    early_emitted: bool = False
    closed_emitted: bool = False


@dataclass
class FlowTableStats:
    flows_seen: int = 0
    flows_evicted: int = 0
    early_decisions: int = 0
    closed_decisions: int = 0
    max_flows_observed: int = 0


@dataclass
class FlowTable:
    max_flows: int = 4096
    early_packets: int = 10
    early_ms: float = 1000.0
    idle_timeout: float = 120.0
    client_hint: tuple[str, int] | None = None
    _flows: OrderedDict = field(default_factory=OrderedDict)
    stats: FlowTableStats = field(default_factory=FlowTableStats)

    def __post_init__(self) -> None:
        if self.max_flows <= 0:
            raise ValueError("max_flows must be positive")
        if self.early_packets <= 0:
            raise ValueError("early_packets must be positive")

    @staticmethod
    def _key(pkt: ParsedPacket) -> tuple:
        return (pkt.proto, tuple(sorted((pkt.src, pkt.dst))))

    def _new_flow(self, pkt: ParsedPacket) -> Flow:
        syn = bool(pkt.proto == 6 and pkt.flags & dpkt.tcp.TH_SYN and not pkt.flags & dpkt.tcp.TH_ACK)
        if syn:
            client, server = pkt.src, pkt.dst
        elif self.client_hint and pkt.src == self.client_hint:
            client, server = pkt.src, pkt.dst
        elif self.client_hint and pkt.dst == self.client_hint:
            client, server = pkt.dst, pkt.src
        else:
            client, server = (pkt.src, pkt.dst) if pkt.src[1] >= pkt.dst[1] else (pkt.dst, pkt.src)
        flow = Flow(flow_id=self.stats.flows_seen, proto=pkt.proto, client=client, server=server)
        self.stats.flows_seen += 1
        return flow

    def add(self, pkt: ParsedPacket) -> list[tuple[FlowEntry, str]]:
        """Add one packet; return the entries that are ready for a decision.

        Each item is ``(entry, reason)`` with reason ``"early"`` or ``"closed"``.
        """
        key = self._key(pkt)
        out: list[tuple[FlowEntry, str]] = []
        entry = self._flows.get(key)
        if entry is not None:
            if pkt.ts - entry.last_ts > self.idle_timeout:
                out.extend(self._emit_closed(entry))
                del self._flows[key]
                entry = None
        if entry is None:
            flow = self._new_flow(pkt)
            entry = FlowEntry(flow=flow, first_ts=pkt.ts, last_ts=pkt.ts)
            self._flows[key] = entry
            while len(self._flows) > self.max_flows:
                _, old = self._flows.popitem(last=False)
                self.stats.flows_evicted += 1
                out.extend(self._emit_closed(old))
        self._flows.move_to_end(key)

        direction = 1 if pkt.src == entry.flow.client else -1
        entry.flow.packets.append(Pkt(
            ts=pkt.ts, direction=direction, wire_len=pkt.wire_len,
            payload_len=len(pkt.payload), payload=pkt.payload,
            flags=pkt.flags, seq=pkt.seq, ack=pkt.ack, win=pkt.win, opts=pkt.opts,
        ))
        entry.last_ts = pkt.ts
        if pkt.proto == 6 and pkt.flags & dpkt.tcp.TH_SYN:
            entry.flow.seen_syn = True
        if pkt.proto == 6 and (pkt.flags & dpkt.tcp.TH_FIN or pkt.flags & dpkt.tcp.TH_RST):
            entry.flow.closed = True

        if entry.flow.closed:
            out.extend(self._emit_closed(entry))
            del self._flows[key]
            return out
        if not entry.early_emitted and (
            len(entry.flow.packets) >= self.early_packets
            or (pkt.ts - entry.first_ts) * 1000.0 >= self.early_ms
        ):
            entry.early_emitted = True
            self.stats.early_decisions += 1
            out.append((entry, "early"))
        self.stats.max_flows_observed = max(self.stats.max_flows_observed, len(self._flows))
        return out

    def _emit_closed(self, entry: FlowEntry) -> list[tuple[FlowEntry, str]]:
        if entry.closed_emitted:
            return []
        entry.closed_emitted = True
        self.stats.closed_decisions += 1
        return [(entry, "closed")]

    def drain(self) -> list[tuple[FlowEntry, str]]:
        """Flush every remaining flow as closed (end of capture)."""
        out = []
        for entry in self._flows.values():
            out.extend(self._emit_closed(entry))
        self._flows.clear()
        return out

    def snapshot(self) -> dict:
        return {
            "active_flows": len(self._flows),
            "flows_seen": self.stats.flows_seen,
            "flows_evicted": self.stats.flows_evicted,
            "early_decisions": self.stats.early_decisions,
            "closed_decisions": self.stats.closed_decisions,
            "max_flows_observed": self.stats.max_flows_observed,
        }
