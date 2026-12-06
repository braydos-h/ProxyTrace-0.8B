#!/usr/bin/env python3
"""Train tabular baselines with session-level splits and report calibrated metrics."""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
    roc_auc_score,
    roc_curve,
)
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

ROOT = Path(__file__).resolve().parents[1]
ID_COLS = {
    "experiment_id", "flow_id", "session_id", "vantage", "label", "class",
    "workload", "mode", "fingerprint", "netem", "is_proxy", "proto",
    "client_port", "server_port",
    "sequence_json", "missing_json", "tls_parse_error", "tls_tls_parse_error",
    "handshake_complete",
}
CAT_COLS = ["tls_tls_version", "tls_alpn", "tls_server_alpn", "tls_server_cipher", "tls_server_tls_version", "tls_ja3", "tls_ja4"]


def ece(y_true: np.ndarray, p: np.ndarray, bins: int = 15) -> float:
    edges = np.linspace(0.0, 1.0, bins + 1)
    total = 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        mask = (p >= lo) & (p < hi if hi < 1 else p <= hi)
        if mask.sum() == 0:
            continue
        total += mask.mean() * abs(y_true[mask].mean() - p[mask].mean())
    return float(total)


def metrics(y: np.ndarray, p: np.ndarray) -> dict:
    out = {
        "n": int(len(y)),
        "positives": int(y.sum()),
        "negatives": int((1 - y).sum()),
        "roc_auc": float(roc_auc_score(y, p)) if len(set(y)) > 1 else None,
        "pr_auc": float(average_precision_score(y, p)) if len(set(y)) > 1 else None,
        "brier": float(brier_score_loss(y, p)),
        "ece": ece(y, p),
    }
    fpr, tpr, thresholds = roc_curve(y, p)
    for target in (0.01, 0.05, 0.10):
        idx = np.searchsorted(fpr, target)
        idx = min(idx, len(fpr) - 1)
        out[f"tpr_at_fpr_{target:.2f}"] = float(tpr[idx])
        out[f"threshold_at_fpr_{target:.2f}"] = float(thresholds[idx])
    # Operating point: best F1 on this split (descriptive only; not for test selection).
    best = (0.0, 0.0, 0.0)
    for t in np.linspace(0.05, 0.95, 19):
        pred = (p >= t).astype(int)
        f1 = f1_score(y, pred, zero_division=0)
        if f1 > best[0]:
            best = (f1, t, float(pred.mean()))
    out["best_f1"] = float(best[0])
    out["best_threshold"] = float(best[1])
    out["predicted_positive_rate"] = float(best[2])
    pred = (p >= best[1]).astype(int)
    p_, r_, f_, _ = precision_recall_fscore_support(y, pred, average="binary", zero_division=0)
    out.update({"precision": float(p_), "recall": float(r_), "f1": float(f_), "confusion": confusion_matrix(y, pred).tolist()})
    return out


def build_preprocessor(X: pd.DataFrame, scale: bool) -> ColumnTransformer:
    numeric = [c for c in X.columns if c not in CAT_COLS]
    categorical = [c for c in CAT_COLS if c in X.columns]
    num_steps = [("impute", SimpleImputer(strategy="median", add_indicator=True))]
    if scale:
        num_steps.append(("scale", StandardScaler()))
    return ColumnTransformer(
        [
            ("num", Pipeline(num_steps), numeric),
            ("cat", Pipeline([
                ("impute", SimpleImputer(strategy="most_frequent")),
                ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
            ]), categorical),
        ],
        remainder="drop",
        verbose_feature_names_out=False,
    )


def make_models() -> dict:
    models = {
        "logreg": (LogisticRegression(max_iter=3000, class_weight="balanced", random_state=42), True),
        "random_forest": (RandomForestClassifier(
            n_estimators=500, min_samples_leaf=2, class_weight="balanced_subsample",
            random_state=42, n_jobs=-1,
        ), False),
        "hist_gbdt": (HistGradientBoostingClassifier(max_iter=400, learning_rate=0.05, random_state=42), False),
        "mlp": (MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=1500, early_stopping=True, random_state=42), True),
    }
    try:
        from xgboost import XGBClassifier
        models["xgboost"] = (XGBClassifier(
            n_estimators=400, max_depth=4, learning_rate=0.05, subsample=0.9,
            colsample_bytree=0.9, eval_metric="logloss", random_state=42, n_jobs=4,
        ), False)
    except Exception:
        pass
    try:
        from lightgbm import LGBMClassifier
        models["lightgbm"] = (LGBMClassifier(
            n_estimators=400, num_leaves=31, learning_rate=0.05, subsample=0.9,
            colsample_bytree=0.9, random_state=42, n_jobs=4, verbosity=-1,
        ), False)
    except Exception:
        pass
    return models


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--features", default="datasets/features/pilot-v1/flows.parquet")
    parser.add_argument("--test-session", default=None)
    parser.add_argument("--cal-session", default=None)
    parser.add_argument("--exclude-fingerprint", action="store_true", help="drop JA3/JA4 features")
    parser.add_argument("--feature-group", default="tls", choices=["shape", "tls", "full"],
                        help="shape = no TLS metadata; tls = TLS handshake stats but no JA3/JA4; full = all")
    parser.add_argument("--drop-rtt", action="store_true", help="drop SYN RTT and IAT features")
    parser.add_argument("--label", default="is_proxy", choices=["is_proxy", "class"])
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    df = pd.read_parquet(ROOT / args.features if not Path(args.features).is_absolute() else args.features)
    sessions = sorted(df["session_id"].unique())
    test_session = args.test_session or sessions[-1]
    cal_session = args.cal_session or (sessions[-2] if len(sessions) > 1 else None)
    train_sessions = [s for s in sessions if s not in {test_session, cal_session}]
    if not train_sessions:
        train_sessions = [s for s in sessions if s != test_session]
    print("sessions:", sessions)
    print("train:", train_sessions, "cal:", cal_session, "test:", test_session)

    train = df[df["session_id"].isin(train_sessions)].copy()
    cal = df[df["session_id"] == cal_session].copy() if cal_session else df.iloc[0:0].copy()
    test = df[df["session_id"] == test_session].copy()

    if args.label == "is_proxy":
        y_train, y_cal, y_test = train["is_proxy"].to_numpy(), cal["is_proxy"].to_numpy(), test["is_proxy"].to_numpy()
    else:
        # Binary proxy-vs-benign for now; multi-class is a separate experiment.
        y_train, y_cal, y_test = train["is_proxy"].to_numpy(), cal["is_proxy"].to_numpy(), test["is_proxy"].to_numpy()

    drop = set(ID_COLS)
    if args.feature_group == "shape":
        drop |= {c for c in df.columns if c.startswith("tls_")}
    elif args.feature_group == "tls" or args.exclude_fingerprint:
        drop |= {"tls_ja3", "tls_ja4"}
    if args.drop_rtt:
        drop |= {c for c in df.columns if "iat_ms" in c or c == "tcp_syn_rtt_ms"}
    X_train = train.drop(columns=[c for c in drop if c in train.columns])
    X_cal = cal.drop(columns=[c for c in drop if c in cal.columns]) if len(cal) else cal
    X_test = test.drop(columns=[c for c in drop if c in test.columns])

    outdir = Path(args.out) if args.out else ROOT / "experiments" / f"baselines-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    outdir.mkdir(parents=True, exist_ok=True)
    results = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "features": str(args.features),
        "split": {"train": train_sessions, "calibration": cal_session, "test": test_session},
        "counts": {
            "train": int(len(train)), "calibration": int(len(cal)), "test": int(len(test)),
            "train_pos": int(y_train.sum()), "test_pos": int(y_test.sum()),
        },
        "feature_count": int(X_train.shape[1]),
        "feature_group": args.feature_group,
        "drop_rtt": args.drop_rtt,
        "models": {},
    }

    for name, (model, scale) in make_models().items():
        try:
            pipe = Pipeline([("pre", build_preprocessor(X_train, scale)), ("clf", model)])
            pipe.fit(X_train, y_train)
            p_cal = pipe.predict_proba(X_cal)[:, 1] if len(cal) else np.array([])
            p_test = pipe.predict_proba(X_test)[:, 1]
            raw = metrics(y_test, p_test)
            calibrated = None
            if len(cal) and len(set(y_cal)) > 1:
                iso = IsotonicRegression(out_of_bounds="clip")
                iso.fit(p_cal, y_cal)
                p_iso = iso.predict(p_test)
                calibrated = metrics(y_test, p_iso)
            results["models"][name] = {
                "raw_test": raw,
                "calibrated_test": calibrated,
                "test_predictions": [float(x) for x in p_test],
            }
            print(f"\n{name}: raw AUC={raw['roc_auc']} PR-AUC={raw['pr_auc']} ECE={raw['ece']:.3f}")
            if calibrated:
                print(f"{name}: calibrated AUC={calibrated['roc_auc']} ECE={calibrated['ece']:.3f}")
        except Exception as exc:
            results["models"][name] = {"error": repr(exc)}
            print(f"{name}: FAILED {exc!r}")

    # Save predictions alongside flow identifiers for error analysis.
    pred_df = test[["experiment_id", "flow_id", "label", "class", "session_id", "workload", "fingerprint"]].copy()
    for name, res in results["models"].items():
        if "test_predictions" in res:
            pred_df[f"p_{name}"] = res["test_predictions"]
    pred_df.to_parquet(outdir / "test_predictions.parquet", index=False)
    (outdir / "metrics.json").write_text(json.dumps(results, indent=2) + "\n")
    (outdir / "config.json").write_text(json.dumps(vars(args), indent=2) + "\n")
    print("\nwrote", outdir)


if __name__ == "__main__":
    main()
