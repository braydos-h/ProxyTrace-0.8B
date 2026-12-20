#!/usr/bin/env python3
"""Per-feature separation report for a feature table.

For every numeric feature: single-feature ROC-AUC, oriented AUC, and the
per-class mean/std. Writes JSON, a Markdown table and, with --plot, per-class
histograms for the top features as PNGs.

Usage::

    .venv/bin/python training/feature_report.py \
        --features datasets/features/vps-v2/flows.parquet \
        --out reports/vps2-feature-report.json --top 20
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

ID_LIKE = {"is_proxy", "flow_id", "client_port", "server_port"}


def build(df: pd.DataFrame) -> dict:
    y = df["is_proxy"].to_numpy()
    rows = []
    for c in df.select_dtypes(include=[np.number]).columns:
        if c in ID_LIKE:
            continue
        v = df[c]
        if v.isna().any() or v.nunique() < 2:
            continue
        auc = roc_auc_score(y, v.to_numpy())
        pos, neg = v[y == 1], v[y == 0]
        rows.append({
            "feature": c,
            "auc": round(float(auc), 4),
            "auc_oriented": round(float(max(auc, 1 - auc)), 4),
            "proxy_mean": round(float(pos.mean()), 4),
            "proxy_std": round(float(pos.std()), 4),
            "benign_mean": round(float(neg.mean()), 4),
            "benign_std": round(float(neg.std()), 4),
        })
    rows.sort(key=lambda r: -r["auc_oriented"])
    return {
        "flows": int(len(df)),
        "proxy": int(y.sum()),
        "benign": int((1 - y).sum()),
        "sessions": int(df["session_id"].nunique()) if "session_id" in df else 0,
        "n_features": len(rows),
        "features": rows,
    }


def markdown(report: dict, top: int) -> str:
    lines = [
        f"{report['flows']} flows ({report['proxy']} proxy, {report['benign']} benign), "
        f"{report['sessions']} sessions, {report['n_features']} numeric features.",
        "",
        "| Feature | AUC | Proxy mean ± sd | Benign mean ± sd |",
        "|---|---|---|---|",
    ]
    for r in report["features"][:top]:
        lines.append(
            f"| `{r['feature']}` | {r['auc']:.4f} | {r['proxy_mean']} ± {r['proxy_std']} | "
            f"{r['benign_mean']} ± {r['benign_std']} |"
        )
    return "\n".join(lines)


def plot(df: pd.DataFrame, report: dict, outdir: Path, top: int) -> list[str]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    outdir.mkdir(parents=True, exist_ok=True)
    paths = []
    y = df["is_proxy"].to_numpy()
    for r in report["features"][:top]:
        v = df[r["feature"]].to_numpy()
        fig, ax = plt.subplots(figsize=(5, 3))
        ax.hist(v[y == 0], bins=20, alpha=.6, label="benign", color="#6ee7b7")
        ax.hist(v[y == 1], bins=20, alpha=.6, label="proxy", color="#f5b942")
        ax.set_title(f"{r['feature']} (AUC {r['auc']:.3f})")
        ax.legend()
        fig.tight_layout()
        path = outdir / f"{r['feature']}.png"
        fig.savefig(path, dpi=110)
        plt.close(fig)
        paths.append(str(path))
    return paths


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--features", default="datasets/features/vps-v2/flows.parquet")
    ap.add_argument("--out", default="reports/feature-report.json")
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--plot", action="store_true")
    ap.add_argument("--plot-dir", default="reports/features")
    args = ap.parse_args()

    df = pd.read_parquet(args.features)
    report = build(df)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n")
    md = out.with_suffix(".md")
    md.write_text(markdown(report, args.top) + "\n")
    if args.plot:
        report["plots"] = plot(df, report, Path(args.plot_dir), min(args.top, 8))
        out.write_text(json.dumps(report, indent=2) + "\n")
    print(markdown(report, 6))
    print(f"\nwrote {out} and {md}")


if __name__ == "__main__":
    main()
