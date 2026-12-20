#!/usr/bin/env python3
"""Build the flow-level feature table from labelled experiment pcaps."""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd

from proxytrace.features.extract import extract_pcap, flatten_record

ROOT = Path(__file__).resolve().parents[1]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", default="pilot-v1")
    parser.add_argument("--include-smoke", action="store_true")
    parser.add_argument("--holdout-session", default=None,
                        help="session reserved for testing; recorded in the manifest split")
    parser.add_argument("--cal-session", default=None,
                        help="session reserved for calibration; recorded in the manifest split")
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    outdir = Path(args.out) if args.out else ROOT / "datasets" / "features" / args.version
    outdir.mkdir(parents=True, exist_ok=True)

    records = []
    flat = []
    skipped = []
    for meta_path in sorted((ROOT / "experiments").glob("*/*/metadata.json")):
        meta = json.loads(meta_path.read_text())
        if meta.get("session_id", "").endswith("smoke") and not args.include_smoke:
            continue
        pcap = meta_path.parent / "client.pcap"
        if not pcap.exists() or pcap.stat().st_size == 0:
            skipped.append((meta["experiment_id"], "missing_client_pcap"))
            continue
        flows = extract_pcap(pcap, meta["class"], meta["experiment_id"], vantage="client")
        if not flows:
            skipped.append((meta["experiment_id"], "no_valid_flows"))
            continue
        for r in flows:
            r["session_id"] = meta["session_id"]
            r["fingerprint"] = meta.get("fingerprint", "")
            r["netem"] = meta.get("netem", "")
            r["workload"] = meta.get("workload", "")
            r["mode"] = meta.get("mode", "")
            records.append(r)
            flat.append(flatten_record(r) | {
                "session_id": meta["session_id"],
                "fingerprint": meta.get("fingerprint", ""),
                "netem": meta.get("netem", ""),
                "workload": meta.get("workload", ""),
                "mode": meta.get("mode", ""),
                "class": meta["class"],
                "is_proxy": 1 if meta["class"] == "reality" else 0,
            })

    if not flat:
        raise SystemExit("no flows extracted")

    df = pd.DataFrame(flat)
    # Deterministic order.
    df = df.sort_values(["experiment_id", "flow_id"]).reset_index(drop=True)
    parquet = outdir / "flows.parquet"
    df.to_parquet(parquet, index=False)
    jsonl = outdir / "flows.jsonl"
    with jsonl.open("w") as fh:
        for r in sorted(records, key=lambda x: (x["experiment_id"], x["flow_id"])):
            fh.write(json.dumps(r, sort_keys=True) + "\n")

    counts = {
        "flows": int(len(df)),
        "experiments": int(df["experiment_id"].nunique()),
        "by_class": dict(sorted(Counter(df["class"]).items())),
        "by_session": dict(sorted(Counter(df["session_id"]).items())),
        "by_fingerprint": dict(sorted(Counter(df["fingerprint"]).items())),
        "by_netem": dict(sorted(Counter(df["netem"]).items())),
        "by_workload": dict(sorted(Counter(df["workload"]).items())),
        "proxy_flows": int(df["is_proxy"].sum()),
        "benign_flows": int((1 - df["is_proxy"]).sum()),
        "missing_client_hello": int((df["tls_client_hello_len"].fillna(0) == 0).sum()),
        "sessions": sorted(df["session_id"].unique().tolist()),
    }
    manifest = {
        "schema_version": "features-v1",
        "dataset": "proxytrace-pilot",
        "version": args.version,
        "created_utc": datetime.now(UTC).isoformat(),
        "feature_file": parquet.name,
        "feature_sha256": sha256(parquet),
        "jsonl_file": jsonl.name,
        "jsonl_sha256": sha256(jsonl),
        "counts": counts,
        "skipped": skipped,
        "notes": "Client-side vantage. Identity fields (IP/port/raw SNI) excluded.",
    }
    if args.holdout_session or args.cal_session:
        known = set(counts["sessions"])
        for name in (args.holdout_session, args.cal_session):
            if name and name not in known:
                raise SystemExit(f"split session {name!r} not in the dataset: {sorted(known)}")
        manifest["split"] = {
            "scheme": "session",
            "holdout": [args.holdout_session] if args.holdout_session else [],
            "calibration": args.cal_session,
        }
    (ROOT / "datasets" / "manifests" / f"{args.version}.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(json.dumps(counts, indent=2))
    if skipped:
        print("skipped:", skipped[:10], "..." if len(skipped) > 10 else "")


if __name__ == "__main__":
    main()
