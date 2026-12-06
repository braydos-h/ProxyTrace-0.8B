#!/usr/bin/env python3
"""How much of a perfect held-out score is achievable by chance?

The per-session test sets in this pilot contain 8-11 flows. With that few
samples a large fraction of individual features separate the classes perfectly
by accident, so "ROC-AUC = 1.0" carries much less information than it appears
to. This script quantifies that for every session:

* the number of single features that perfectly separate the session,
* the number expected under the null hypothesis of random labels,
* an exact permutation p-value for the best single feature.
"""
from __future__ import annotations

import argparse
import itertools
import json
import sys
from math import comb
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "training"))

import common  # noqa: E402


def feature_matrix(df: pd.DataFrame, feature_group: str, drop_rtt: bool) -> pd.DataFrame:
    drop = set(common.ID_COLS)
    if feature_group == "shape":
        drop |= {c for c in df.columns if c.startswith("tls_")}
    elif feature_group == "tls":
        drop |= {"tls_ja3", "tls_ja4"}
    if drop_rtt:
        drop |= {c for c in df.columns if "iat_ms" in c or c == "tcp_syn_rtt_ms"}
    cols = [c for c in df.columns if c not in drop]
    num = [c for c in cols if pd.api.types.is_numeric_dtype(df[c])]
    return df[num]


def analyse_session(sub: pd.DataFrame, X: pd.DataFrame, n_perm: int, seed: int) -> dict:
    y = sub["is_proxy"].to_numpy()
    n, npos = len(y), int(y.sum())
    nneg = n - npos
    if npos == 0 or nneg == 0:
        return {"n": n, "note": "single-class session"}
    aucs = {}
    for c in X.columns:
        v = X[c].astype(float)
        if v.isna().all() or v.nunique() < 2:
            continue
        vv = v.fillna(v.median()).to_numpy()
        aucs[c] = float(roc_auc_score(y, vv))
    perfect = [c for c, a in aucs.items() if a in (0.0, 1.0)]
    # Under random labels the probability that one feature separates perfectly
    # (in either direction) is 2 / C(n, npos).
    p_perfect = 2.0 / comb(n, npos)
    expected = len(aucs) * p_perfect
    best = max(aucs.items(), key=lambda kv: abs(kv[1] - 0.5))

    # Exact permutation test for the best feature (all label assignments).
    vals = X[best[0]].astype(float).fillna(X[best[0]].median()).to_numpy()
    obs = abs(roc_auc_score(y, vals) - 0.5)
    if comb(n, npos) <= 20000:
        count, total = 0, 0
        for pos_idx in itertools.combinations(range(n), npos):
            yp = np.zeros(n, dtype=int)
            yp[list(pos_idx)] = 1
            total += 1
            if abs(roc_auc_score(yp, vals) - 0.5) >= obs - 1e-12:
                count += 1
        perm_p = count / total
        perm_mode = "exact"
    else:
        rng = np.random.default_rng(seed)
        count = 0
        for _ in range(n_perm):
            yp = rng.permutation(y)
            if abs(roc_auc_score(yp, vals) - 0.5) >= obs - 1e-12:
                count += 1
        perm_p = (count + 1) / (n_perm + 1)
        perm_mode = f"monte-carlo({n_perm})"

    return {
        "n": n,
        "positives": npos,
        "negatives": nneg,
        "n_features_tested": len(aucs),
        "n_perfect_single_features": len(perfect),
        "expected_perfect_under_null": expected,
        "p_single_feature_perfect": p_perfect,
        "best_feature": best[0],
        "best_feature_auc": best[1],
        "best_feature_permutation_p": perm_p,
        "permutation_mode": perm_mode,
        "median_abs_auc_minus_half": float(np.median([abs(a - 0.5) for a in aucs.values()])),
        "examples_perfect": perfect[:8],
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--features", default="datasets/features/pilot-v1/flows.parquet")
    ap.add_argument("--feature-group", default="shape", choices=["shape", "tls", "full"])
    ap.add_argument("--drop-rtt", action="store_true", default=True)
    ap.add_argument("--keep-rtt", dest="drop_rtt", action="store_false")
    ap.add_argument("--sessions", nargs="*", default=None)
    ap.add_argument("--n-perm", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    fpath = Path(args.features)
    df = pd.read_parquet(fpath if fpath.is_absolute() else ROOT / fpath)
    X = feature_matrix(df, args.feature_group, args.drop_rtt)
    sessions = args.sessions or sorted(df["session_id"].unique())
    out = {"feature_group": args.feature_group, "drop_rtt": args.drop_rtt,
           "n_features": int(X.shape[1]), "sessions": {}}
    for s in sessions:
        s = common.resolve_session(s, sorted(df["session_id"].unique()))
        sub = df[df["session_id"] == s]
        res = analyse_session(sub, X.loc[sub.index], args.n_perm, args.seed)
        out["sessions"][s] = res
        if "note" in res:
            print(f"{s:32s} {res['note']}")
            continue
        print(f"{s:32s} n={res['n']:3d} ({res['positives']}+/{res['negatives']}-) "
              f"perfect features={res['n_perfect_single_features']:3d}/{res['n_features_tested']} "
              f"(expected by chance {res['expected_perfect_under_null']:.1f}) "
              f"best={res['best_feature']} AUC={res['best_feature_auc']:.3f} "
              f"perm_p={res['best_feature_permutation_p']:.4f}")
    if args.out:
        common.write_json(Path(args.out), out)
        print("wrote", args.out)


if __name__ == "__main__":
    main()
