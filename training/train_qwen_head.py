#!/usr/bin/env python3
"""Evaluate Qwen3.5-0.8B frozen embeddings and zero-shot label readout."""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from train_baselines import metrics

ROOT = Path(__file__).resolve().parents[1]
LABELS = ["benign", "proxy", "vpn", "unknown"]


def choose_cal(test: str, sessions: list[str], meta: pd.DataFrame) -> str | None:
    candidates = []
    for s in sessions:
        if s == test:
            continue
        sub = meta[meta.session_id == s]
        npos, nneg = int(sub.is_proxy.sum()), int((1 - sub.is_proxy).sum())
        if npos and nneg:
            candidates.append((-min(npos, nneg), -len(sub), s))
    return sorted(candidates)[0][2] if candidates else None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", default="datasets/features/qwen-v1")
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    d = ROOT / args.dir
    X = np.load(d / "embeddings.npy")
    probs = np.load(d / "label_probs.npy")
    meta = pd.read_parquet(d / "meta.parquet")
    sessions = sorted(meta.session_id.unique())
    outdir = Path(args.out) if args.out else ROOT / "experiments" / f"qwen-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    outdir.mkdir(parents=True, exist_ok=True)

    preds = []
    cal = {}
    for test in sessions:
        cals = choose_cal(test, sessions, meta)
        if cals is None:
            continue
        train_sessions = [s for s in sessions if s not in {test, cals}]
        tr = meta.session_id.isin(train_sessions).to_numpy()
        ca = (meta.session_id == cals).to_numpy()
        te = (meta.session_id == test).to_numpy()
        if tr.sum() < 10 or meta.loc[te, "is_proxy"].nunique() < 2:
            continue
        p = meta.loc[te, ["experiment_id", "flow_id", "session_id", "class", "workload", "fingerprint", "is_proxy"]].copy()
        # Frozen embedding classifiers.
        for name, clf in {
            "qwen_logreg": LogisticRegression(max_iter=3000, class_weight="balanced", random_state=42),
            "qwen_mlp": MLPClassifier(hidden_layer_sizes=(64,), max_iter=2000, early_stopping=True, random_state=42),
        }.items():
            pipe = Pipeline([("scale", StandardScaler()), ("clf", clf)])
            pipe.fit(X[tr], meta.loc[tr, "is_proxy"].to_numpy())
            p[name] = pipe.predict_proba(X[te])[:, 1]
            cal.setdefault(name, {"y": [], "p": []})
            cal[name]["y"].append(meta.loc[ca, "is_proxy"].to_numpy())
            cal[name]["p"].append(pipe.predict_proba(X[ca])[:, 1])
        # Zero-shot label readout (proxy vs benign; ignore vpn/unknown mass).
        z = probs[:, LABELS.index("proxy")] / (probs[:, LABELS.index("proxy")] + probs[:, LABELS.index("benign")] + 1e-9)
        p["qwen_zeroshot"] = z[te]
        cal.setdefault("qwen_zeroshot", {"y": [], "p": []})
        cal["qwen_zeroshot"]["y"].append(meta.loc[ca, "is_proxy"].to_numpy())
        cal["qwen_zeroshot"]["p"].append(z[ca])
        preds.append(p)

    pooled = pd.concat(preds, ignore_index=True)
    results = {"created_utc": datetime.now(timezone.utc).isoformat(), "n": int(len(pooled)), "models": {}}
    for name in [c for c in pooled.columns if c.startswith("qwen_")]:
        y = pooled.is_proxy.to_numpy()
        p = pooled[name].to_numpy()
        cy = np.concatenate(cal[name]["y"])
        cp = np.concatenate(cal[name]["p"])
        iso = IsotonicRegression(out_of_bounds="clip").fit(cp, cy)
        pc = iso.predict(p)
        thr = float(np.quantile(cp[cy == 0], 0.99)) if (cy == 0).sum() else 0.5
        pred = (p >= thr).astype(int)
        tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
        fn = int(((pred == 0) & (y == 1)).sum()); tn = int(((pred == 0) & (y == 0)).sum())
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        results["models"][name] = {
            "raw": metrics(y, p),
            "calibrated": metrics(y, pc),
            "at_cal_fpr_1pct": {
                "threshold": thr, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
                "tpr": rec, "fpr": fp / (fp + tn) if fp + tn else 0.0,
                "precision": prec, "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
            },
            "per_session_auc": {
                s: float(roc_auc_score(g.is_proxy, g[name]))
                for s, g in pooled.groupby("session_id") if g.is_proxy.nunique() > 1
            },
        }
    pooled.to_parquet(outdir / "predictions.parquet", index=False)
    (outdir / "metrics.json").write_text(json.dumps(results, indent=2) + "\n")
    for name, res in results["models"].items():
        r, c, op = res["raw"], res["calibrated"], res["at_cal_fpr_1pct"]
        print(f"{name:14s} AUC={r['roc_auc']:.4f} PR-AUC={r['pr_auc']:.4f} F1={r['f1']:.3f} ECE={r['ece']:.3f} | "
              f"cal AUC={c['roc_auc']:.4f} ECE={c['ece']:.3f} | @calFPR1% TPR={op['tpr']:.3f} "
              f"FPR={op['fpr']:.3f} P={op['precision']:.3f} F1={op['f1']:.3f}")
    print("wrote", outdir)


if __name__ == "__main__":
    main()
