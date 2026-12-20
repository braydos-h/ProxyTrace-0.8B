"""Feature extraction from reconstructed flows.

Features are metadata-only: packet sizes, directions, timing, TCP flags/options
and cleartext TLS handshake fields. No application payload is interpreted.
Identity fields (IPs, ports, raw SNI) are deliberately absent.
"""
from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from statistics import mean, pstdev

import dpkt
import numpy as np

from proxytrace.features.tls import TLSSummary, parse_tls
from proxytrace.flows.pcap import Flow, Pkt, candidate_flows, reconstruct_flows


def _q(values: list[float], q: float) -> float | None:
    if not values:
        return None
    return float(np.quantile(values, q))


def stats(values: Iterable[float]) -> dict:
    vals = [float(v) for v in values]
    if not vals:
        return {
            "n": 0, "mean": None, "std": None, "min": None, "max": None,
            "q25": None, "q50": None, "q75": None, "q90": None,
        }
    return {
        "n": len(vals),
        "mean": float(mean(vals)),
        "std": float(pstdev(vals)) if len(vals) > 1 else 0.0,
        "min": float(min(vals)),
        "max": float(max(vals)),
        "q25": _q(vals, 0.25),
        "q50": _q(vals, 0.50),
        "q75": _q(vals, 0.75),
        "q90": _q(vals, 0.90),
    }


def _reassemble(packets: list[Pkt]) -> bytes:
    segs = [(p.seq, p.payload) for p in packets if p.payload]
    if not segs:
        return b""
    base = segs[0][0]
    chunks: dict[int, bytes] = {}
    for seq, payload in segs:
        rel = (seq - base) & 0xFFFFFFFF
        chunks[rel] = payload
    end = max(rel + len(payload) for rel, payload in chunks.items())
    buf = bytearray(end)
    filled = bytearray(end)
    for rel, payload in chunks.items():
        buf[rel:rel + len(payload)] = payload
        filled[rel:rel + len(payload)] = b"\x01" * len(payload)
    # Truncate at the first gap so the TLS parser does not see zeros as records.
    try:
        first_gap = filled.index(0)
        return bytes(buf[:first_gap])
    except ValueError:
        return bytes(buf)


def _flags(packets: list[Pkt]) -> dict:
    out = {"syn": 0, "synack": 0, "fin": 0, "rst": 0, "psh": 0, "ack": 0}
    for p in packets:
        if p.flags & dpkt.tcp.TH_SYN:
            out["syn"] += 1
            if p.flags & dpkt.tcp.TH_ACK:
                out["synack"] += 1
        if p.flags & dpkt.tcp.TH_FIN:
            out["fin"] += 1
        if p.flags & dpkt.tcp.TH_RST:
            out["rst"] += 1
        if p.flags & dpkt.tcp.TH_PUSH:
            out["psh"] += 1
        if p.flags & dpkt.tcp.TH_ACK:
            out["ack"] += 1
    return out


def _bursts(packets: list[Pkt], idle_ms: float = 100.0) -> dict:
    if not packets:
        return {"count": 0, "mean_pkts": 0.0, "max_pkts": 0, "mean_bytes": 0.0, "max_bytes": 0,
                "idle_count": 0, "max_idle_ms": 0.0}
    bursts = []
    cur_dir = packets[0].direction
    cur_pkts = 0
    cur_bytes = 0
    for p in packets:
        if p.direction != cur_dir:
            bursts.append((cur_pkts, cur_bytes))
            cur_dir = p.direction
            cur_pkts = 0
            cur_bytes = 0
        cur_pkts += 1
        cur_bytes += p.wire_len
    bursts.append((cur_pkts, cur_bytes))
    idle = [1000.0 * (b.ts - a.ts) for a, b in zip(packets, packets[1:], strict=False) if 1000.0 * (b.ts - a.ts) > idle_ms]
    return {
        "count": len(bursts),
        "mean_pkts": float(mean([b[0] for b in bursts])),
        "max_pkts": int(max(b[0] for b in bursts)),
        "mean_bytes": float(mean([b[1] for b in bursts])),
        "max_bytes": int(max(b[1] for b in bursts)),
        "idle_count": len(idle),
        "max_idle_ms": float(max(idle)) if idle else 0.0,
    }


def _aggregate(packets: list[Pkt]) -> dict:
    up = [p for p in packets if p.direction == 1]
    down = [p for p in packets if p.direction == -1]
    iats = [1000.0 * (b.ts - a.ts) for a, b in zip(packets, packets[1:], strict=False)]
    sizes_up = [p.wire_len for p in up]
    sizes_down = [p.wire_len for p in down]
    payload_up = sum(p.payload_len for p in up)
    payload_down = sum(p.payload_len for p in down)
    duration = 1000.0 * (packets[-1].ts - packets[0].ts) if len(packets) > 1 else 0.0
    return {
        "duration_ms": duration,
        "packets": len(packets),
        "packets_up": len(up),
        "packets_down": len(down),
        "bytes_up": sum(sizes_up),
        "bytes_down": sum(sizes_down),
        "payload_up": payload_up,
        "payload_down": payload_down,
        "size_up": stats(sizes_up),
        "size_down": stats(sizes_down),
        "size_all": stats([p.wire_len for p in packets]),
        "iat_ms": stats(iats),
        "bursts": _bursts(packets),
        "direction_changes": sum(1 for a, b in zip(packets, packets[1:], strict=False) if a.direction != b.direction),
        "up_down_byte_ratio": (sum(sizes_up) / sum(sizes_down)) if sum(sizes_down) else None,
        "up_down_pkt_ratio": (len(up) / len(down)) if down else None,
    }


def _early(packets: list[Pkt]) -> dict:
    out = {}
    for n in (10, 20, 50):
        out[f"first{n}"] = _aggregate(packets[:n]) if packets else _aggregate([])
    first_ts = packets[0].ts if packets else 0.0
    for ms in (250, 1000, 3000):
        subset = [p for p in packets if 1000.0 * (p.ts - first_ts) <= ms]
        out[f"first{ms}ms"] = _aggregate(subset) if subset else _aggregate([])
    return out


def _tcp_meta(packets: list[Pkt]) -> dict:
    syn = next((p for p in packets if p.flags & dpkt.tcp.TH_SYN and not p.flags & dpkt.tcp.TH_ACK), None)
    synack = next((p for p in packets if p.flags & dpkt.tcp.TH_SYN and p.flags & dpkt.tcp.TH_ACK), None)
    out = {
        "initial_window": syn.win if syn else None,
        "server_window": synack.win if synack else None,
        "mss": syn.opts.get("mss") if syn else None,
        "wscale": syn.opts.get("wscale") if syn else None,
        "sack_permitted": bool(syn.opts.get("sack_permitted")) if syn else False,
        "timestamps": bool(syn and "tsval" in syn.opts) if syn else False,
        "syn_rtt_ms": (1000.0 * (synack.ts - syn.ts)) if syn and synack else None,
    }
    return out


def _tls_features(flow: Flow) -> dict:
    up = [p for p in flow.packets if p.direction == 1]
    down = [p for p in flow.packets if p.direction == -1]
    client_data = _reassemble(up)
    server_data = _reassemble(down)
    c = parse_tls([client_data]) if client_data else TLSSummary()
    s = parse_tls([server_data]) if server_data else TLSSummary()
    out = c.as_dict()
    out.update({
        "server_hello_len": s.server_hello_len,
        "server_cipher": s.server_cipher,
        "server_alpn": s.server_alpn,
        "server_tls_version": s.tls_version,
        "server_record_count": len(s.record_lengths),
        "server_record_max": max(s.record_lengths) if s.record_lengths else 0,
        "client_record_count": len(c.record_lengths),
        "client_record_max": max(c.record_lengths) if c.record_lengths else 0,
        "tls_parse_error": c.parse_error,
    })
    return out


def _sequence(packets: list[Pkt], max_len: int = 64) -> list[dict]:
    out = []
    prev = None
    for p in packets[:max_len]:
        dt = 0.0 if prev is None else max(0.0, 1000.0 * (p.ts - prev))
        out.append({"dir": 1 if p.direction == 1 else 0, "size": min(p.wire_len, 2000), "dt_ms": min(dt, 5000.0)})
        prev = p.ts
    return out


def flow_features(flow: Flow) -> dict:
    packets = flow.packets
    tls = _tls_features(flow) if flow.proto == 6 else {}
    agg = _aggregate(packets)
    tcp = _tcp_meta(packets) if flow.proto == 6 else {}
    flags = _flags(packets) if flow.proto == 6 else {}
    # Retransmissions with payload, per direction.
    seen = set()
    retrans = 0
    for p in packets:
        if p.payload_len:
            key = (p.direction, p.seq, p.payload_len)
            if key in seen:
                retrans += 1
            seen.add(key)
    rec = {
        "flow_id": flow.flow_id,
        "proto": flow.proto,
        "client_port": flow.client[1],
        "server_port": flow.server[1],
        "packets": agg["packets"],
        "duration_ms": agg["duration_ms"],
        "bytes_up": agg["bytes_up"],
        "bytes_down": agg["bytes_down"],
        "payload_up": agg["payload_up"],
        "payload_down": agg["payload_down"],
        "packets_up": agg["packets_up"],
        "packets_down": agg["packets_down"],
        "size_up": agg["size_up"],
        "size_down": agg["size_down"],
        "size_all": agg["size_all"],
        "iat_ms": agg["iat_ms"],
        "bursts": agg["bursts"],
        "direction_changes": agg["direction_changes"],
        "up_down_byte_ratio": agg["up_down_byte_ratio"],
        "up_down_pkt_ratio": agg["up_down_pkt_ratio"],
        "early": _early(packets),
        "tcp": tcp,
        "flags": flags,
        "retransmissions": retrans,
        "tls": tls,
        "sequence": _sequence(packets),
        "handshake_complete": bool(flow.proto == 6 and flags.get("syn", 0) > 0 and flags.get("synack", 0) > 0),
        "missing": [],
    }
    if flow.proto == 6 and not tls.get("client_hello_len"):
        rec["missing"].append("client_hello")
    if not tcp.get("syn_rtt_ms"):
        rec["missing"].append("syn_rtt")
    return rec


def extract_pcap(path: str | Path, label: str, experiment_id: str, vantage: str = "client") -> list[dict]:
    flows = candidate_flows(reconstruct_flows(path))
    out = []
    for f in flows:
        rec = flow_features(f)
        # Drop capture-edge artefacts (e.g., the tail of a pre-capture probe)
        # and empty flows. QUIC has no TCP handshake and is kept if it carries data.
        if f.proto == 6:
            if not rec["handshake_complete"]:
                continue
        elif f.proto == 17:
            if rec["payload_up"] + rec["payload_down"] == 0:
                continue
        rec.update({"experiment_id": experiment_id, "label": label, "vantage": vantage})
        out.append(rec)
    return out


def flatten_record(rec: dict) -> dict:
    """Flatten a nested record for tabular models. Keeps sequence as JSON."""
    out = {
        "experiment_id": rec["experiment_id"],
        "flow_id": rec["flow_id"],
        "label": rec["label"],
        "vantage": rec.get("vantage", "client"),
        "proto": rec["proto"],
        "packets": rec["packets"],
        "duration_ms": rec["duration_ms"],
        "bytes_up": rec["bytes_up"],
        "bytes_down": rec["bytes_down"],
        "payload_up": rec["payload_up"],
        "payload_down": rec["payload_down"],
        "packets_up": rec["packets_up"],
        "packets_down": rec["packets_down"],
        "direction_changes": rec["direction_changes"],
        "up_down_byte_ratio": rec["up_down_byte_ratio"],
        "up_down_pkt_ratio": rec["up_down_pkt_ratio"],
        "retransmissions": rec["retransmissions"],
        "handshake_complete": rec["handshake_complete"],
        "sequence_json": json.dumps(rec["sequence"]),
        "missing_json": json.dumps(rec["missing"]),
    }
    for group in ("size_up", "size_down", "size_all", "iat_ms"):
        for k, v in rec[group].items():
            out[f"{group}_{k}"] = v
    for k, v in rec["bursts"].items():
        out[f"burst_{k}"] = v
    for k, v in rec.get("tcp", {}).items():
        out[f"tcp_{k}"] = v
    for k, v in rec.get("flags", {}).items():
        out[f"flag_{k}"] = v
    for k, v in rec.get("tls", {}).items():
        if k in ("record_lengths",):
            out["tls_record_count"] = len(v)
            out["tls_record_max"] = max(v) if v else 0
            out["tls_record_first"] = v[0] if v else 0
        elif isinstance(v, (str, int, float, bool)) or v is None:
            out[f"tls_{k}"] = v
    for window, agg in rec["early"].items():
        for k, v in agg.items():
            if isinstance(v, dict):
                for kk, vv in v.items():
                    out[f"early_{window}_{k}_{kk}"] = vv
            elif not isinstance(v, list):
                out[f"early_{window}_{k}"] = v
    return out
