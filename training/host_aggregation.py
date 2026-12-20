#!/usr/bin/env python3
"""Host-level aggregation simulation.

A per-flow detector is usually deployed behind a host-level decision: a host
is suspicious if any (or enough) of its flows are. This script pools the
committed held-out predictions of the tabular runs, groups flows by capture
experiment (a homogeneous cluster, the closest thing to a host this dataset
has), and compares:

  * flow level: ROC-AUC over all pooled flows;
  * host level, max:  host score = max flow score, truth = any proxy flow;
  * host level, mean: host score = mean flow score, same truth.

Every pooled flow is out-of-sample for the model that scored it, but the runs
use different models on different session folds; that limitation is recorded
in the report.

Usage::

    .venv/bin/python training/host_aggregation.py --model logreg
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]

# One run per session fold; the early-window run duplicates s3 and is skipped.
RUNS = [
    "experiments/vps2-cross-fp-safari",
    "experiments/vps2-cross-fp-firefox",
    "experiments/vps2-cross-workload",
    "experiments/vps2-ssh-holdout",
    "experiments/vps2-cross-version",
]


def load(runs: list[str], model: str) -> pd.DataFrame:
    frames = []
    for run in runs:
        path = ROOT / run / "predictions_test.csv"
        df = pd.read_csv(path)
        col = f"p_{model}"
        if col not in df.columns:
            continue
        frames.append(pd.DataFrame({
            "run": run,
            "experiment_id": df["experiment_id"],
            "class": df["class"],
            "is_proxy": df["is_proxy"],
            "p": df[col],
        }))
    if not frames:
        raise SystemExit(f"no predictions for model {model!r}")
    return pd.concat(frames, ignore_index=True)


def host_level(df: pd.DataFrame, how: str) -> dict:
    grouped = df.groupby("experiment_id").agg(
        truth=("is_proxy", "max"), score=("p", how), n=("p", "size"))
    y = grouped["truth"].to_numpy()
    s = grouped["score"].to_numpy()
    out = {
        "hosts": int(len(grouped)),
        "positive_hosts": int(y.sum()),
        "negative_hosts": int((1 - y).sum()),
        "auc": round(float(roc_auc_score(y, s)), 4) if len(set(y.tolist())) > 1 else None,
        "at_0.5": {
            "tpr": round(float((s[y == 1] >= 0.5).mean()), 4) if (y == 1).any() else None,
            "fpr": round(float((s[y == 0] >= 0.5).mean()), 4) if (y == 0).any() else None,
        },
        "by_class": {
            cls: {"hosts": int(len(g)), "flagged": int((g["score"] >= 0.5).sum())}
            for cls, g in grouped.assign(cls=df.groupby("experiment_id")["class"].first()).groupby("cls")
        },
    }
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model", default="logreg")
    ap.add_argument("--out", default="experiments/host-aggregation")
    args = ap.parse_args()

    df = load(RUNS, args.model)
    flow_auc = (
        round(float(roc_auc_score(df["is_proxy"], df["p"])), 4)
        if df["is_proxy"].nunique() > 1 else None
    )
    report = {
        "model": args.model,
        "runs": RUNS,
        "pooled_flows": int(len(df)),
        "flow_level_auc": flow_auc,
        "host_level_max": host_level(df, "max"),
        "host_level_mean": host_level(df, "mean"),
        "caveat": ("hosts are capture experiments; the runs use different models on "
                   "different session folds, and each host mixes a single class by capture"),
    }
    outdir = ROOT / args.out
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / f"{args.model}.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in ("pooled_flows", "flow_level_auc")}, indent=2))
    for k in ("host_level_max", "host_level_mean"):
        r = report[k]
        print(k, {"hosts": r["hosts"], "pos": r["positive_hosts"], "neg": r["negative_hosts"],
                  "auc": r["auc"], "at_0.5": r["at_0.5"]})
    print("wrote", outdir / f"{args.model}.json")


if __name__ == "__main__":
    main()
