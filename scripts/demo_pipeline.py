#!/usr/bin/env python3
"""End-to-end demo over held-out predictions, with a recorded report.

Chain: committed held-out predictions -> shadow policy engine -> JSONL audit
events -> summary. This exercises the same PolicyEngine the detector uses,
on real held-out scores, without needing captures, weights or root.

Usage::

    .venv/bin/python scripts/demo_pipeline.py \
        --run experiments/lora-fold3-chrome-wan10 --out reports/demo-fold3
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from proxytrace.policy.engine import PolicyConfig, PolicyEngine  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run", default="experiments/lora-fold3-chrome-wan10")
    ap.add_argument("--out", default=None)
    ap.add_argument("--threshold-flag", type=float, default=0.5)
    ap.add_argument("--threshold-block", type=float, default=0.99)
    args = ap.parse_args()

    run = Path(args.run)
    if not run.is_absolute():
        run = ROOT / run
    outdir = Path(args.out) if args.out else ROOT / "reports" / f"demo-{run.name}"
    outdir.mkdir(parents=True, exist_ok=True)

    rows = list(csv.DictReader((run / "predictions_test.csv").open(encoding="utf-8")))
    engine = PolicyEngine(
        PolicyConfig(
            threshold_flag=args.threshold_flag,
            threshold_block=args.threshold_block,
            mode="shadow",
        ),
        audit_path=outdir / "events.jsonl",
    )
    for r in rows:
        engine.decide(
            flow_id=f"{r['experiment_id']}:{r['flow_id']}",
            score=float(r["p_proxy"]),
            meta={"class": r["class"], "workload": r["workload"]},
        )

    decisions = Counter(e["decision"] for e in engine.events)
    truths = Counter(
        ("proxy" if r["is_proxy"] == "1" else "benign") for r in rows
    )
    summary = {
        "run": str(run.relative_to(ROOT)),
        "mode": "shadow",
        "flows": len(rows),
        "ground_truth": dict(truths),
        "decisions": dict(decisions),
        "threshold_flag": args.threshold_flag,
        "threshold_block": args.threshold_block,
        "audit": str((outdir / "events.jsonl").relative_to(ROOT)),
        "note": ("shadow mode never enforces; would_block on a benign flow is a "
                 "false positive the operator would see"),
    }
    (outdir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
