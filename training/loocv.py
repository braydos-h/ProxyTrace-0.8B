#!/usr/bin/env python3
"""Leave-one-session-out evaluation with per-fold calibration.

Each fold trains on all sessions except the test session and a calibration
session, fits an isotonic calibrator on the calibration session, and predicts
the held-out session. Predictions are pooled for aggregate metrics and also
reported per session.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.isotonic import IsotonicRegression
from sklearn.metrics import roc_auc_score
from sklearn.pipeline import Pipeline

from train_baselines import CAT_COLS, ID_COLS, build_preprocessor, make_models, metrics

ROOT = Path(__file__).resolve().parents[1]


def choose_cal(test: str, sessions: list[str], df: pd.DataFrame) -> str | None:
    candidates = []
    for s in sessions:
        if s == test:
            continue
        sub = df[df.session_id == s]
        npos = int(sub.is_proxy.sum())
        nneg = int(len(sub) - npos)
        if npos and nneg:
            candidates.append((-min(npos, nneg), -len(sub), s))
    return sorted(candidates)[0][2] if candidates else None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--features", default="datasets/features/pilot-v1/flows.parquet")
    parser.add_argument("--feature-group", default="shape", choices=["shape", "tls", "full"])
    parser.add_argument("--drop-rtt", action="store_true")
    parser.add_argument("--models", default="logreg,random_forest,hist_gbdt,xgboost,lightgbm")
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    df = pd.read_parquet(ROOT / args.features if not Path(args.features).is_absolute() else args.features)
    sessions = sorted(df.session_id.unique())
    drop = set(ID_COLS)
    if args.feature_group == "shape":
        drop |= {c for c in df.columns if c.startswith("tls_")}
    elif args.feature_group == "tls":
        drop |= {"tls_ja3", "tls_ja4"}
    if args.drop_rtt:
        drop |= {c for c in df.columns if "iat_ms" in c or c == "tcp_syn_rtt_ms"}
    available = [m for m in args.models.split(",") if m in make_models()]

    outdir = Path(args.out) if args.out else ROOT / "experiments" / f"loocv-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    outdir.mkdir(parents=True, exist_ok=True)

    all_preds = []
    cal_data: dict[str, dict[str, list]] = {m: {"y": [], "p": []} for m in available}
    folds = {}
    for test in sessions:
        cal = choose_cal(test, sessions, df)
        if cal is None:
            continue
        train_sessions = [s for s in sessions if s not in {test, cal}]
        train = df[df.session_id.isin(train_sessions)]
        caldf = df[df.session_id == cal]
        testdf = df[df.session_id == test]
        if len(train) < 10 or testdf.is_proxy.nunique() < 2:
            continue
        Xtr = train.drop(columns=[c for c in drop if c in train.columns])
        Xcal = caldf.drop(columns=[c for c in drop if c in caldf.columns])
        Xte = testdf.drop(columns=[c for c in drop if c in testdf.columns])
        ytr = train.is_proxy.to_numpy()
        ycal = caldf.is_proxy.to_numpy()
        yte = testdf.is_proxy.to_numpy()

        pred = testdf[["experiment_id", "flow_id", "session_id", "class", "workload", "fingerprint", "is_proxy"]].copy()
        fold = {"test": test, "cal": cal, "train_sessions": train_sessions,
                "n_train": len(train), "n_cal": len(caldf), "n_test": len(testdf)}
        for name in available:
            model, scale = make_models()[name]
            try:
                pipe = Pipeline([("pre", build_preprocessor(Xtr, scale)), ("clf", model)])
                pipe.fit(Xtr, ytr)
                p = pipe.predict_proba(Xte)[:, 1]
                pred[f"p_{name}"] = p
                iso = IsotonicRegression(out_of_bounds="clip")
                iso.fit(pipe.predict_proba(Xcal)[:, 1], ycal)
                pred[f"pc_{name}"] = iso.predict(p)
                cal_data[name]["y"].append(ycal)
                cal_data[name]["p"].append(pipe.predict_proba(Xcal)[:, 1])
                fold[name] = {
                    "auc": float(roc_auc_score(yte, p)) if len(set(yte)) > 1 else None,
                    "auc_cal": float(roc_auc_score(yte, pred[f"pc_{name}"])) if len(set(yte)) > 1 else None,
                    "n_pos": int(yte.sum()), "n_neg": int((1 - yte).sum()),
                }
            except Exception as exc:
                fold[name] = {"error": repr(exc)}
        folds[test] = fold
        all_preds.append(pred)

    pooled = pd.concat(all_preds, ignore_index=True) if all_preds else pd.DataFrame()
    results = {"created_utc": datetime.now(timezone.utc).isoformat(), "feature_group": args.feature_group,
               "drop_rtt": args.drop_rtt, "folds": folds, "models": {}, "counts": {"n": int(len(pooled))}}
    for name in available:
        if f"p_{name}" not in pooled:
            continue
        y = pooled.is_proxy.to_numpy()
        p = pooled[f"p_{name}"].to_numpy()
        pc = pooled[f"pc_{name}"].to_numpy()
        results["models"][name] = {
            "raw": metrics(y, p),
            "calibrated": metrics(y, pc),
            "per_session_auc": {
                s: float(roc_auc_score(g.is_proxy, g[f"p_{name}"]))
                for s, g in pooled.groupby("session_id") if g.is_proxy.nunique() > 1
            },
        }
        cy = np.concatenate(cal_data[name]["y"]) if cal_data[name]["y"] else np.array([])
        cp = np.concatenate(cal_data[name]["p"]) if cal_data[name]["p"] else np.array([])
        ops = {}
        if len(cy) and len(set(cy)) > 1:
            for target in (0.01, 0.05, 0.10):
                thr = float(np.quantile(cp[cy == 0], 1 - target))
                pred = (p >= thr).astype(int)
                tn, fp = int(((pred == 0) & (y == 0)).sum()), int(((pred == 1) & (y == 0)).sum())
                fn, tp = int(((pred == 0) & (y == 1)).sum()), int(((pred == 1) & (y == 1)).sum())
                prec = tp / (tp + fp) if tp + fp else 0.0
                rec = tp / (tp + fn) if tp + fn else 0.0
                f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
                ops[f"cal_fpr_{target:.2f}"] = {
                    "threshold": thr, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
                    "tpr": rec, "fpr": fp / (fp + tn) if fp + tn else 0.0,
                    "precision": prec, "f1": f1,
                    "predicted_positive_rate": float(pred.mean()),
                }
            # Best F1 threshold on calibration.
            best = (0.0, 0.5)
            for t in np.linspace(0.05, 0.95, 91):
                pred_cal = (cp >= t).astype(int)
                tp = int(((pred_cal == 1) & (cy == 1)).sum())
                fp = int(((pred_cal == 1) & (cy == 0)).sum())
                fn = int(((pred_cal == 0) & (cy == 1)).sum())
                prec = tp / (tp + fp) if tp + fp else 0.0
                rec = tp / (tp + fn) if tp + fn else 0.0
                f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
                if f1 > best[0]:
                    best = (f1, float(t))
            thr = best[1]
            pred = (p >= thr).astype(int)
            tn, fp = int(((pred == 0) & (y == 0)).sum()), int(((pred == 1) & (y == 0)).sum())
            fn, tp = int(((pred == 0) & (y == 1)).sum()), int(((pred == 1) & (y == 1)).sum())
            prec = tp / (tp + fp) if tp + fp else 0.0
            rec = tp / (tp + fn) if tp + fn else 0.0
            ops["cal_best_f1"] = {
                "threshold": thr, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
                "tpr": rec, "fpr": fp / (fp + tn) if fp + tn else 0.0,
                "precision": prec, "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
                "cal_f1": best[0],
            }
        results["models"][name]["operating_points"] = ops
    pooled.to_parquet(outdir / "predictions.parquet", index=False)
    (outdir / "metrics.json").write_text(json.dumps(results, indent=2) + "\n")
    (outdir / "config.json").write_text(json.dumps(vars(args), indent=2) + "\n")

    print(f"pooled flows={len(pooled)} sessions={pooled.session_id.nunique() if len(pooled) else 0}")
    for name, res in results["models"].items():
        raw, cal = res["raw"], res["calibrated"]
        print(f"{name:14s} AUC={raw['roc_auc']} PR-AUC={raw['pr_auc']} F1={raw['f1']:.3f} "
              f"ECE={raw['ece']:.3f} | cal AUC={cal['roc_auc']} ECE={cal['ece']:.3f} "
              f"F1={cal['f1']:.3f} tpr@1%={cal['tpr_at_fpr_0.01']}")
        op = res.get("operating_points", {}).get("cal_fpr_0.01")
        if op:
            print(f"  at cal FPR=1%: threshold={op['threshold']:.3f} TPR={op['tpr']:.3f} "
                  f"FPR={op['fpr']:.3f} precision={op['precision']:.3f} F1={op['f1']:.3f} fp={op['fp']} fn={op['fn']}")
    print("wrote", outdir)


if __name__ == "__main__":
    main()
