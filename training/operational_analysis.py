#!/usr/bin/env python3
"""Operational evaluation of the committed held-out predictions.

Turns per-flow probabilities into the quantities a deployment would actually
be judged on, without needing the pcaps:

  * base-rate precision at realistic proxy prevalences (P6.5);
  * false positives per million flows, including the resolution floor that a
    26-negative calibration session imposes;
  * a session-level aggregation simulation (P6.6), with its limits stated;
  * risk-coverage / abstention curves (P5.10);
  * a failure taxonomy of the misclassified flows (P6.8).

Only committed experiment outputs are read. Nothing is retrained.
"""
from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "training"))
import common  # noqa: E402

PREVALENCES = (1e-6, 1e-5, 1e-4, 1e-3, 1e-2, 1e-1)

RUNS = {
    "fold1-matched-chrome": "experiments/lora-fold1-matched-chrome-fixed",
    "fold2-matched-download": "experiments/lora-fold2-matched-download",
    "fold3-chrome-wan10": "experiments/lora-fold3-chrome-wan10",
}


def read_predictions(path: Path) -> dict:
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    return {
        "y": np.array([int(r["is_proxy"]) for r in rows], dtype=int),
        "p": np.array([float(r["p_proxy"]) for r in rows], dtype=float),
        "class": [r["class"] for r in rows],
        "workload": [r["workload"] for r in rows],
        "session": [r["session_id"] for r in rows],
        "experiment": [r["experiment_id"] for r in rows],
    }


def precision_at_prevalence(tpr: float, fpr: float, prevalence: float) -> float:
    """Positive predictive value when proxies are `prevalence` of all flows."""
    denom = prevalence * tpr + (1.0 - prevalence) * fpr
    return (prevalence * tpr / denom) if denom > 0 else 0.0


def fppm(fpr: float) -> float:
    """False positives per million benign flows."""
    return float(fpr) * 1_000_000.0


def risk_coverage(y: np.ndarray, p: np.ndarray, n_points: int = 11) -> list[dict]:
    """Accuracy on the most confident flows, ranked by |p - 0.5|."""
    order = np.argsort(-np.abs(p - 0.5))
    out = []
    for frac in np.linspace(0.0, 1.0, n_points):
        k = int(round(frac * len(y)))
        if k == 0:
            continue
        idx = order[:k]
        out.append({
            "coverage": k / len(y),
            "accuracy": float((y[idx] == (p[idx] >= 0.5)).mean()),
            "n": k,
        })
    return out


def taxonomy(rows: dict, threshold: float) -> dict:
    pred = (rows["p"] >= threshold).astype(int)
    errors = pred != rows["y"]
    items = []
    for i in np.flatnonzero(errors):
        items.append({
            "kind": "false_positive" if rows["y"][i] == 0 else "false_negative",
            "class": rows["class"][i],
            "workload": rows["workload"][i],
            "p_proxy": round(float(rows["p"][i]), 6),
        })
    counts: dict[str, int] = {}
    for it in items:
        key = f"{it['kind']}:{it['class']}"
        counts[key] = counts.get(key, 0) + 1
    return {"errors": len(items), "counts": dict(sorted(counts.items())), "items": items}


def session_aggregation(rows: dict, threshold: float) -> dict:
    """Simulate a host-level decision: flag a host if any of its flows is flagged.

    A session is the only grouping available in the committed predictions, and
    each test session mixes classes, so this is a coarse stand-in for a host,
    not a real host aggregation.
    """
    out = {}
    for session in sorted(set(rows["session"])):
        mask = np.array([s == session for s in rows["session"]])
        flagged = int(((rows["p"][mask] >= threshold)).sum())
        out[session] = {
            "flows": int(mask.sum()),
            "positives": int(rows["y"][mask].sum()),
            "flagged": flagged,
            "any_flagged": flagged > 0,
            "note": "session-level stand-in; a real host aggregates many sessions",
        }
    return out


def evaluate_run(run_dir: Path, target_fpr: float) -> dict:
    cal = read_predictions(run_dir / "predictions_cal.csv")
    test = read_predictions(run_dir / "predictions_test.csv")
    thr = common.threshold_at_fpr(cal["y"], cal["p"], target_fpr)["threshold"]
    tm = common.threshold_metrics(test["y"], test["p"], thr)
    n_neg_cal = int((cal["y"] == 0).sum())
    floor_fpr = 1.0 / n_neg_cal if n_neg_cal else None
    # The test FPR is estimated from 4-5 negatives, so the honest FPR to plan
    # with is the calibration resolution floor, not the observed zero.
    planning_fpr = floor_fpr
    tpr = tm["recall"] or 0.0
    return {
        "run": str(run_dir.relative_to(ROOT)),
        "threshold": thr,
        "test_metrics": tm,
        "negatives_in_calibration": n_neg_cal,
        "resolution_floor_fpr": floor_fpr,
        "resolution_floor_fppm": fppm(floor_fpr) if floor_fpr else None,
        "observed_test_fpr": tm["fpr"],
        "observed_test_fppm": fppm(tm["fpr"]) if tm["fpr"] is not None else None,
        "base_rate": {
            f"{pi:g}": {
                "prevalence": pi,
                "precision_at_planning_fpr": precision_at_prevalence(tpr, planning_fpr, pi)
                if planning_fpr is not None else None,
                "precision_at_observed_fpr": precision_at_prevalence(tpr, tm["fpr"], pi)
                if tm["fpr"] is not None else None,
            }
            for pi in PREVALENCES
        },
        "risk_coverage": risk_coverage(test["y"], test["p"]),
        "failure_taxonomy": taxonomy(test, thr),
        "session_aggregation": session_aggregation(test, thr),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target-fpr", type=float, default=0.01)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    outdir = Path(args.out) if args.out else ROOT / "experiments" / (
        f"operational-{common.datetime.now(common.UTC).strftime('%Y%m%d-%H%M%S')}")
    outdir.mkdir(parents=True, exist_ok=True)

    report = {
        "created_utc": common.datetime.now(common.UTC).isoformat(),
        "target_fpr": args.target_fpr,
        "runs": {name: evaluate_run(ROOT / path, args.target_fpr) for name, path in RUNS.items()},
    }
    common.write_json(outdir / "report.json", report)

    for name, r in report["runs"].items():
        tm = r["test_metrics"]
        print(f"{name}: TPR={tm['recall']} FPR={tm['fpr']} "
              f"floor={r['resolution_floor_fppm']:.0f} FPPM "
              f"P@1e-4={r['base_rate']['0.0001']['precision_at_planning_fpr']:.4f}")
    print("wrote", outdir / "report.json")


if __name__ == "__main__":
    main()
