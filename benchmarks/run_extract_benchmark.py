#!/usr/bin/env python3
"""Benchmark the passive extractor on synthetic traffic.

Generates a pcap with a chosen number of TLS-shaped flows, runs the same
`extract_pcap` path the CLI uses, and records throughput, per-flow latency and
peak memory. Synthetic traffic keeps the benchmark reproducible without
publishing captures; it is not a claim about real-world traces.

Usage::

    .venv/bin/python benchmarks/run_extract_benchmark.py --flows 2000
"""
from __future__ import annotations

import argparse
import json
import resource
import socket
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

import dpkt

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from proxytrace.features.extract import extract_pcap, flow_features  # noqa: E402
from proxytrace.flows.pcap import candidate_flows, reconstruct_flows  # noqa: E402

CLIENT = "10.0.0.10"
SERVER = "10.0.0.20"


def _eth(ip: dpkt.ip.IP) -> bytes:
    return bytes(dpkt.ethernet.Ethernet(
        src=b"\x02\x00\x00\x00\x00\x01", dst=b"\x02\x00\x00\x00\x00\x02",
        type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def _tcp(src, sport, dst, dport, seq, ack, flags, data=b"") -> bytes:
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags, data=data)
    tcp.win = 64240
    tcp.opts = b"\x02\x04\x05\xb4"
    tcp.off = 6
    return _eth(dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst),
                          p=dpkt.ip.IP_PROTO_TCP, data=tcp))


def _client_hello(sni: str = "example.com") -> bytes:
    name = sni.encode()
    server_name = b"\x00" + len(name).to_bytes(2, "big") + name
    sni_data = len(server_name).to_bytes(2, "big") + server_name
    ext = (0).to_bytes(2, "big") + len(sni_data).to_bytes(2, "big") + sni_data
    body = b"\x03\x03" + bytes(range(32)) + b"\x20" + bytes(32)
    ciphers = b"\x13\x01\x13\x02\xc0\x2b"
    body += len(ciphers).to_bytes(2, "big") + ciphers + b"\x01\x00"
    body += len(ext).to_bytes(2, "big") + ext
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


def generate(path: Path, n_flows: int, seed: int = 0) -> int:
    """Write `n_flows` TLS-shaped TCP flows; return the packet count."""
    import random
    rng = random.Random(seed)
    hello = _client_hello()
    packets = 0
    with path.open("wb") as fh:
        writer = dpkt.pcap.Writer(fh)
        ts = 0.0

        def emit(buf: bytes) -> None:
            nonlocal ts
            ts += 0.0005
            writer.writepkt(buf, ts=ts)

        for i in range(n_flows):
            cport = 40000 + (i % 20000)
            dport = 443
            cseq, sseq = 1000, 2000
            emit(_tcp(CLIENT, cport, SERVER, dport, cseq, 0, dpkt.tcp.TH_SYN))
            emit(_tcp(SERVER, dport, CLIENT, cport, sseq, cseq + 1, dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK))
            emit(_tcp(CLIENT, cport, SERVER, dport, cseq + 1, sseq + 1, dpkt.tcp.TH_ACK))
            emit(_tcp(CLIENT, cport, SERVER, dport, cseq + 1, sseq + 1, dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, hello))
            n = rng.randint(4, 12)
            for k in range(n):
                payload = b"\x17\x03\x03" + rng.randint(64, 1448).to_bytes(2, "big") + b"z" * 32
                emit(_tcp(CLIENT, cport, SERVER, dport, cseq + 1 + len(hello) + 37 * k, sseq + 1 + 37 * k,
                          dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, payload))
                emit(_tcp(SERVER, dport, CLIENT, cport, sseq + 1 + 37 * k, cseq + 1 + len(hello) + 37 * (k + 1),
                          dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, payload))
            emit(_tcp(CLIENT, cport, SERVER, dport, cseq + 1 + len(hello) + 37 * n, sseq + 1 + 37 * n,
                      dpkt.tcp.TH_FIN | dpkt.tcp.TH_ACK))
            packets += 7 + 2 * n
    return packets


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--flows", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    with tempfile.TemporaryDirectory() as tmp:
        pcap = Path(tmp) / "synthetic.pcap"
        packets = generate(pcap, args.flows, args.seed)

        t0 = time.perf_counter()
        records = extract_pcap(pcap, label="benign", experiment_id="bench")
        elapsed = time.perf_counter() - t0

        # Per-flow latency, measured on the same reconstruction path.
        flows = candidate_flows(reconstruct_flows(pcap))
        latencies = []
        for flow in flows:
            t = time.perf_counter()
            flow_features(flow)
            latencies.append((time.perf_counter() - t) * 1000.0)

    latencies.sort()
    per_flow_ms = elapsed * 1000.0 / max(len(records), 1)
    rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0

    def pct(q: float) -> float | None:
        if not latencies:
            return None
        idx = min(len(latencies) - 1, int(round(q * (len(latencies) - 1))))
        return round(latencies[idx], 4)

    result = {
        "created_utc": datetime.now(UTC).isoformat(),
        "pcap": "synthetic TLS-shaped flows (not committed)",
        "requested_flows": args.flows,
        "extracted_flows": len(records),
        "packets": packets,
        "seed": args.seed,
        "wall_seconds": round(elapsed, 4),
        "flows_per_second": round(len(records) / elapsed, 2) if elapsed else None,
        "packets_per_second": round(packets / elapsed, 2) if elapsed else None,
        "mean_ms_per_flow": round(per_flow_ms, 4),
        "p50_ms_per_flow": pct(0.50),
        "p95_ms_per_flow": pct(0.95),
        "peak_rss_mb": round(rss_mb, 1),
        "note": "synthetic traffic; latency measured per reconstructed flow",
    }
    out = Path(args.out) if args.out else ROOT / "benchmarks" / (
        f"extract-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    print("wrote", out)


if __name__ == "__main__":
    main()
