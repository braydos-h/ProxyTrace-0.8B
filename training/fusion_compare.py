#!/usr/bin/env python3
"""Fuse the language-model and tabular scores on one held-out fold.

Both runs must have scored the same test session, so the flows are joined on
(experiment_id, flow_id). Three detectors are compared on identical flows:

  * tabular alone (the ``--tabular`` score column of a baseline run),
  * the LoRA adapter alone (``p_proxy``),
  * fusion: mean of the rank-normalised scores (and the mean probability).

Rank fusion is used because the two score distributions are on different
scales and the sample is far too small to fit a stacked model honestly.

Usage::

    .venv/bin/python training/fusion_compare.py \
        --lora experiments/vps2-lora-fold3 \
        --tabular experiments/vps2-cross-fp-safari --tabular-col p_logreg
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import rankdata
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT = Path(__file__).resolve().parents[1]


def metrics(y: np.ndarray, p: np.ndarray) -> dict:
    both = len(set(y.tolist())) > 1
    return {
        "n": int(len(y)),
        "roc_auc": round(float(roc_auc_score(y, p)), 4) if both else None,
        "pr_auc": round(float(average_precision_score(y, p)), 4) if both else None,
    }


def fuse(lora: pd.DataFrame, tab: pd.DataFrame, tab_col: str) -> pd.DataFrame:
    keys = ["experiment_id", "flow_id"]
    df = lora[keys + ["is_proxy", "class", "p_proxy"]].merge(
        tab[keys + [tab_col]], on=keys, how="inner")
    if df.empty:
        raise SystemExit("the two runs share no flows; they must score the same session")
    r1 = rankdata(df["p_proxy"]) / len(df)
    r2 = rankdata(df[tab_col]) / len(df)
    df["rank_fusion"] = (r1 + r2) / 2.0
    df["prob_fusion"] = (df["p_proxy"] + df[tab_col]) / 2.0
    return df


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--lora", required=True)
    ap.add_argument("--tabular", required=True)
    ap.add_argument("--tabular-col", default="p_logreg")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    lora = pd.read_csv(ROOT / args.lora / "predictions_test.csv")
    tab = pd.read_csv(ROOT / args.tabular / "predictions_test.csv")
    if args.tabular_col not in tab.columns:
        raise SystemExit(f"{args.tabular_col} not in {args.tabular}/predictions_test.csv; "
                         f"available: {[c for c in tab.columns if c.startswith('p_')]}")
    df = fuse(lora, tab, args.tabular_col)
    y = df["is_proxy"].to_numpy()

    report = {
        "lora": args.lora,
        "tabular": args.tabular,
        "tabular_col": args.tabular_col,
        "matched_flows": int(len(df)),
        "positives": int(y.sum()),
        "detectors": {
            "tabular": metrics(y, df[args.tabular_col].to_numpy()),
            "lora": metrics(y, df["p_proxy"].to_numpy()),
            "rank_fusion": metrics(y, df["rank_fusion"].to_numpy()),
            "prob_fusion": metrics(y, df["prob_fusion"].to_numpy()),
        },
        "caveat": "one small fold; a fusion that ties the best single detector is not an improvement",
    }
    outdir = Path(args.out) if args.out else ROOT / "experiments" / "fusion-fold3"
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    df.to_csv(outdir / "fused_predictions.csv", index=False)
    print(json.dumps(report["detectors"], indent=2))
    print("wrote", outdir)


if __name__ == "__main__":
    main()
