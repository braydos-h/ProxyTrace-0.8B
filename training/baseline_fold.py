#!/usr/bin/env python3
"""Conventional baselines on exactly the same session fold as the LoRA runs.

Shares `common.make_split`, `common.fit_calibrator`, `common.threshold_at_fpr`
and `common.cluster_bootstrap` with `train_qwen_lora.py`, so the language model
and the tabular models are scored by identical code on identical data.

Preprocessing (imputation, scaling, one-hot encoding) is fitted on the training
split only.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.pipeline import Pipeline
from sklearn.tree import DecisionTreeClassifier

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "training"))

import common  # noqa: E402
from train_baselines import build_preprocessor, make_models  # noqa: E402


def feature_columns(df: pd.DataFrame, feature_group: str, drop_rtt: bool) -> list[str]:
    drop = set(common.ID_COLS)
    if feature_group == "shape":
        drop |= {c for c in df.columns if c.startswith("tls_")}
    elif feature_group == "early":
        # Only the early-window aggregates (first N packets / first N ms).
        drop |= {c for c in df.columns if not c.startswith("early_")}
    elif feature_group == "tls":
        drop |= {"tls_ja3", "tls_ja4"}
    if drop_rtt:
        drop |= {c for c in df.columns if "iat_ms" in c or c == "tcp_syn_rtt_ms"}
    return [c for c in df.columns if c not in drop]


def evaluate(name: str, model, Xtr, ytr, Xcal, ycal, Xte, yte, groups, args) -> dict:
    t0 = time.time()
    model.fit(Xtr, ytr)
    fit_s = time.time() - t0
    t0 = time.time()
    p_cal = model.predict_proba(Xcal)[:, 1] if len(Xcal) else np.array([])
    p_te = model.predict_proba(Xte)[:, 1]
    infer_s = time.time() - t0

    cal, cal_info = common.fit_calibrator(ycal, p_cal, args.calibration) if len(p_cal) else (None, {"method": "none"})
    thr = {"raw": common.threshold_at_fpr(ycal, p_cal, args.target_fpr) if len(p_cal) else {}}
    if cal is not None:
        thr["calibrated"] = common.threshold_at_fpr(
            ycal, common.apply_calibrator(cal, p_cal), args.target_fpr)

    out = {
        "fit_seconds": fit_s,
        "infer_seconds": infer_s,
        "infer_ms_per_flow": 1000.0 * infer_s / max(len(Xte), 1),
        "calibration_fit": cal_info,
        "test": {
            "uncalibrated": {
                "scores": common.score_metrics(yte, p_te),
                "at_threshold": common.threshold_metrics(yte, p_te, thr["raw"].get("threshold"))
                if thr["raw"].get("threshold") is not None else None,
                "threshold_selection": thr.get("raw"),
                "bootstrap_ci": common.cluster_bootstrap(
                    yte, p_te, groups, thr["raw"].get("threshold"), args.bootstrap, args.seed)
                if thr["raw"].get("threshold") is not None else None,
            },
        },
    }
    if cal is not None:
        pc = common.apply_calibrator(cal, p_te)
        out["test"]["calibrated"] = {
            "scores": common.score_metrics(yte, pc),
            "at_threshold": common.threshold_metrics(yte, pc, thr["calibrated"]["threshold"]),
            "threshold_selection": thr.get("calibrated"),
            "bootstrap_ci": common.cluster_bootstrap(
                yte, pc, groups, thr["calibrated"]["threshold"], args.bootstrap, args.seed),
        }
    else:
        out["test"]["calibrated"] = {"note": "no calibrator fitted"}
    if len(p_cal):
        out["calibration_split"] = {
            "uncalibrated": {"scores": common.score_metrics(ycal, p_cal)},
        }
    out["p_test"] = p_te
    out["fitted_model"] = model
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--features", default="datasets/features/pilot-v1/flows.parquet")
    ap.add_argument("--test-session", default="matched-chrome")
    ap.add_argument("--cal-session", default="chrome-lan")
    ap.add_argument("--feature-group", default="shape", choices=["shape", "tls", "full", "early"])
    ap.add_argument("--drop-rtt", action="store_true")
    ap.add_argument("--max-train", type=int, default=0)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--target-fpr", type=float, default=0.01)
    ap.add_argument("--calibration", default="auto", choices=["auto", "isotonic", "platt", "none"])
    ap.add_argument("--bootstrap", type=int, default=2000)
    ap.add_argument("--save-model", default=None,
                    help="name of a model in the results table to persist as model.joblib")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    outdir = Path(args.out) if args.out else ROOT / "experiments" / (
        f"baselines-fold-{time.strftime('%Y%m%d-%H%M%S')}")
    outdir.mkdir(parents=True, exist_ok=True)

    fpath = Path(args.features)
    df = pd.read_parquet(fpath if fpath.is_absolute() else ROOT / fpath)
    split = common.make_split(df, args.test_session, args.cal_session, args.max_train, args.seed)
    leak = common.check_leakage(split)
    cols = feature_columns(df, args.feature_group, args.drop_rtt)
    print("feature group:", args.feature_group, "drop_rtt:", args.drop_rtt, "n_features:", len(cols))
    print("split:", json.dumps(split.summary(), indent=2, default=str))
    print("leakage:", json.dumps(leak, indent=2, default=str))

    Xtr, Xcal, Xte = split.train[cols], split.cal[cols], split.test[cols]
    ytr = split.train["is_proxy"].to_numpy()
    ycal = split.cal["is_proxy"].to_numpy()
    yte = split.test["is_proxy"].to_numpy()
    groups = split.test["experiment_id"].to_numpy()

    models = {k: v for k, v in make_models().items()}
    # Single-feature and depth-limited probes make the leakage question concrete.
    if "tcp_syn_rtt_ms" in cols:
        models["stump_syn_rtt"] = (
            Pipeline([("sel", _ColumnSelect(["tcp_syn_rtt_ms"])),
                      ("clf", DecisionTreeClassifier(max_depth=1, random_state=args.seed))]), False)
    else:
        print("note: tcp_syn_rtt_ms is not in the feature set; skipping the RTT stump")
    models["stump_all"] = (DecisionTreeClassifier(max_depth=1, random_state=args.seed), False)
    models["tree_depth3"] = (DecisionTreeClassifier(max_depth=3, random_state=args.seed), False)

    results = {
        "created_utc": common.datetime.now(common.UTC).isoformat(),
        "config": vars(args),
        "features": cols,
        "n_features": len(cols),
        "split": split.summary(),
        "leakage_check": leak,
        "environment": common.environment_info(),
        "models": {},
    }
    preds = split.test[["experiment_id", "flow_id", "session_id", "class", "workload",
                        "fingerprint", "netem", "is_proxy"]].copy()

    for name, (model, scale) in models.items():
        try:
            if name.startswith("stump_syn_rtt"):
                pipe = model
            elif name in ("stump_all", "tree_depth3"):
                pipe = Pipeline([("pre", build_preprocessor(Xtr, False)), ("clf", model)])
            else:
                pipe = Pipeline([("pre", build_preprocessor(Xtr, scale)), ("clf", model)])
            res = evaluate(name, pipe, Xtr, ytr, Xcal, ycal, Xte, yte, groups, args)
            fitted = res.pop("fitted_model")
            if args.save_model and args.save_model == name:
                import joblib
                joblib.dump(fitted, outdir / "model.joblib")
                common.write_json(outdir / "model_meta.json", {
                    "model": name,
                    "features": cols,
                    "test_session": split.test_session,
                    "cal_session": split.cal_session,
                    "feature_group": args.feature_group,
                    "drop_rtt": bool(args.drop_rtt),
                    "seed": args.seed,
                })
                print(f"saved model {name!r} -> {outdir / 'model.joblib'}")
            p_te = res.pop("p_test")
            preds[f"p_{name}"] = p_te
            # Client-matched subset: the uTLS negatives are produced by a Go
            # client while the REALITY positives are produced by curl, so a
            # model can separate the *client* rather than the proxy. Report the
            # subset where both classes come from the same client family.
            mask = (split.test["class"] != "utls").to_numpy()
            if mask.sum() >= 4 and len(set(yte[mask].tolist())) > 1:
                res["test_client_matched"] = {
                    "n": int(mask.sum()),
                    "positives": int(yte[mask].sum()),
                    "negatives": int((1 - yte[mask]).sum()),
                    "scores": common.score_metrics(yte[mask], p_te[mask]),
                    "at_threshold": common.threshold_metrics(
                        yte[mask], p_te[mask],
                        res["test"]["uncalibrated"]["threshold_selection"].get("threshold"))
                    if res["test"]["uncalibrated"].get("threshold_selection", {}).get("threshold")
                    is not None else None,
                    "note": "test flows excluding the uTLS client class",
                }
            results["models"][name] = res
            s = res["test"]["uncalibrated"]["scores"]
            t = res["test"]["uncalibrated"].get("at_threshold") or {}
            cm = res.get("test_client_matched", {}).get("scores", {})
            print(f"{name:16s} AUC={s['roc_auc']} PR-AUC={s['pr_auc']} Brier={s['brier']} "
                  f"| @cal-thr FPR={t.get('fpr')} TPR={t.get('tpr')} F1={t.get('f1')} "
                  f"| client-matched AUC={cm.get('roc_auc')}")
        except Exception as exc:
            results["models"][name] = {"error": repr(exc)}
            print(f"{name:16s} FAILED {exc!r}")

    preds.to_csv(outdir / "predictions_test.csv", index=False)
    common.write_json(outdir / "metrics.json", results)
    common.write_json(outdir / "config.json", vars(args))
    print("wrote", outdir)


class _ColumnSelect:
    """Minimal sklearn-compatible column selector for single-feature probes."""

    def __init__(self, cols):
        self.cols = cols

    def fit(self, X, y=None):
        self.idx_ = [X.columns.get_loc(c) for c in self.cols]
        return self

    def transform(self, X):
        return X.iloc[:, self.idx_].to_numpy()

    def get_params(self, deep=True):
        return {"cols": self.cols}

    def set_params(self, **kw):
        self.cols = kw.get("cols", self.cols)
        return self


if __name__ == "__main__":
    main()
