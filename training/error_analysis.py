#!/usr/bin/env python3
"""Per-class and per-workload error analysis for a completed run.

Answers the questions the aggregate metrics hide:

* Which benign traffic does the model flag? In particular, does the model use
  "no TLS ClientHello" as a shortcut for "proxy"?
* Are the probabilities usable, or is the model saturated?
* Does the two-token `benign` / one-token `proxy` asymmetry bias the score?
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "training"))

import common  # noqa: E402


def load_features(path: str) -> pd.DataFrame:
    p = Path(path)
    return pd.read_parquet(p if p.is_absolute() else ROOT / p)


def enrich(pred: pd.DataFrame, feats: pd.DataFrame) -> pd.DataFrame:
    cols = ["experiment_id", "flow_id", "tls_client_hello_len", "tls_tls_version",
            "tcp_syn_rtt_ms", "packets", "bytes_up", "bytes_down", "duration_ms", "proto"]
    m = pred.merge(feats[cols], on=["experiment_id", "flow_id"], how="left")
    m["has_client_hello"] = m["tls_client_hello_len"].fillna(0) > 0
    # Length-normalised score: mean per-token log-likelihood removes the
    # two-token vs one-token asymmetry between the label strings.
    n_proxy = 2  # 'proxy' + EOS
    n_benign = 3  # 'ben', 'ign' + EOS
    lp = m["ll_proxy"] / n_proxy
    lb = m["ll_benign"] / n_benign
    mx = np.maximum(lp, lb)
    m["p_proxy_lengthnorm"] = np.exp(lp - mx) / (np.exp(lp - mx) + np.exp(lb - mx))
    m["margin"] = m["ll_proxy"] - m["ll_benign"]
    return m


def breakdown(m: pd.DataFrame, group: str, thr: float | None) -> pd.DataFrame:
    rows = []
    for key, g in m.groupby(group):
        y = g["is_proxy"].to_numpy()
        p = g["p_proxy"].to_numpy()
        rec = {
            group: key,
            "n": len(g),
            "pos": int(y.sum()),
            "neg": int((1 - y).sum()),
            "mean_p": float(p.mean()),
            "min_p": float(p.min()),
            "max_p": float(p.max()),
            "mean_margin": float(g["margin"].mean()),
        }
        if thr is not None:
            pred = (p >= thr).astype(int)
            rec["flagged"] = int(pred.sum())
            rec["flag_rate"] = float(pred.mean())
        rows.append(rec)
    return pd.DataFrame(rows).sort_values(group)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--run", required=True)
    ap.add_argument("--features", default="datasets/features/pilot-v1/flows.parquet")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    run = Path(args.run)
    metrics = json.loads((run / "metrics.json").read_text())
    feats = load_features(args.features)
    thr = (metrics.get("threshold_selection", {}).get("raw") or {}).get("threshold")

    report: dict = {"run": str(run), "threshold_from_calibration": thr, "splits": {}}
    for tag, fname in (("calibration", "predictions_cal.csv"), ("test", "predictions_test.csv"),
                       ("base_test", "predictions_base_test.csv"),
                       ("base_cal", "predictions_base_cal.csv")):
        f = run / fname
        if not f.exists():
            continue
        m = enrich(pd.read_csv(f), feats)
        y = m["is_proxy"].to_numpy()
        entry = {
            "n": int(len(m)),
            "by_class": breakdown(m, "class", thr).to_dict("records"),
            "by_workload": breakdown(m, "workload", thr).to_dict("records"),
            "saturation": {
                "frac_p_below_0.01": float((m["p_proxy"] < 0.01).mean()),
                "frac_p_above_0.99": float((m["p_proxy"] > 0.99).mean()),
                "median_abs_margin": float(m["margin"].abs().median()),
            },
            "length_normalised": {
                "roc_auc": common.score_metrics(y, m["p_proxy_lengthnorm"].to_numpy())["roc_auc"],
                "raw_roc_auc": common.score_metrics(y, m["p_proxy"].to_numpy())["roc_auc"],
                "note": "mean per-token log-likelihood; removes the 2-token vs 3-token "
                        "label-length asymmetry",
            },
        }
        # Non-TLS benign traffic: the shortcut test.
        nt = m[(m["is_proxy"] == 0) & (~m["has_client_hello"])]
        if len(nt):
            entry["benign_without_client_hello"] = {
                "n": int(len(nt)),
                "classes": sorted(nt["class"].unique().tolist()),
                "mean_p": float(nt["p_proxy"].mean()),
                "flagged_at_threshold": int((nt["p_proxy"] >= thr).sum()) if thr else None,
                "flag_rate": float((nt["p_proxy"] >= thr).mean()) if thr else None,
                "flag_rate_by_threshold": {
                    f"{t:g}": float((nt["p_proxy"] >= t).mean()) for t in (0.5, 0.9, 0.99, 0.999)
                },
                "interpretation": "benign flows with no TLS ClientHello; a model that uses "
                                  "'no ClientHello' as a proxy indicator fails here",
            }
        tlsb = m[(m["is_proxy"] == 0) & (m["has_client_hello"])]
        if len(tlsb):
            entry["benign_with_client_hello"] = {
                "n": int(len(tlsb)),
                "mean_p": float(tlsb["p_proxy"].mean()),
                "flag_rate": float((tlsb["p_proxy"] >= thr).mean()) if thr else None,
                "flag_rate_by_threshold": {
                    f"{t:g}": float((tlsb["p_proxy"] >= t).mean()) for t in (0.5, 0.9, 0.99, 0.999)
                },
            }
        report["splits"][tag] = entry

        print("=" * 90)
        print(f"{tag}  (n={len(m)}, threshold={thr})")
        print("-" * 90)
        print(breakdown(m, "class", thr).round(4).to_string(index=False))
        print("\nsaturation:", entry["saturation"])
        print("length-normalised AUC:", entry["length_normalised"]["roc_auc"],
              "vs raw", entry["length_normalised"]["raw_roc_auc"])
        if "benign_without_client_hello" in entry:
            print("benign without ClientHello:", entry["benign_without_client_hello"])
        if "benign_with_client_hello" in entry:
            print("benign with ClientHello:", entry["benign_with_client_hello"])

    if args.out:
        common.write_json(Path(args.out), report)
        print("\nwrote", args.out)


if __name__ == "__main__":
    main()
