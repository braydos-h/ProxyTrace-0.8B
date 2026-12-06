#!/usr/bin/env python3
"""Consolidate LoRA and baseline runs into one comparison report.

Adds a client-matched view of every test prediction: in this dataset the
`utls` negatives come from a Go uTLS client while the `reality` positives come
from curl through SOCKS, so a model can separate the *client* instead of the
proxy. Reporting the subset with the uTLS class removed makes that visible.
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


def subset_metrics(df: pd.DataFrame, pcol: str, thr: float | None) -> dict:
    y = df["is_proxy"].to_numpy()
    p = df[pcol].to_numpy()
    if len(y) == 0:
        return {"n": 0}
    out = {"n": int(len(y)), "positives": int(y.sum()), "negatives": int((1 - y).sum()),
           "scores": common.score_metrics(y, p)}
    if thr is not None:
        out["at_threshold"] = common.threshold_metrics(y, p, thr)
    return out


def analyse_lora(run: Path) -> dict:
    m = json.loads((run / "metrics.json").read_text())
    pred = pd.read_csv(run / "predictions_test.csv")
    thr = (m.get("threshold_selection", {}).get("raw") or {}).get("threshold")
    thr_cal = (m.get("threshold_selection", {}).get("calibrated") or {}).get("threshold")
    res = {
        "run": str(run),
        "test_session": m["split"]["test"]["sessions"],
        "cal_session": m["split"]["calibration"]["sessions"],
        "train_sessions": m["split"]["train"]["sessions"],
        "n_test": int(len(pred)),
        "prompt_variant": m["config"].get("prompt_variant"),
        "trainable_params": m["model"]["trainable_parameters"],
        "optimiser_steps": m["training"]["optimiser_steps"],
        "train_seconds": m["training"]["seconds"],
        "first_loss": m["training"]["first_loss"],
        "final_loss": m["training"]["final_loss"],
        "test": subset_metrics(pred, "p_proxy", thr),
        "test_client_matched": subset_metrics(pred[pred["class"] != "utls"], "p_proxy", thr),
        "calibrated_threshold": thr_cal,
        "inference_flows_per_s": m["inference"]["test_flows_per_s"],
        "peak_rss_mb": m["peak_rss_mb"],
    }
    if "base_model_reference" in m:
        base = pd.read_csv(run / "predictions_base_test.csv")
        bthr = (m["base_model_reference"]["test"]["uncalibrated"].get("threshold_selection")
                or {}).get("threshold")
        res["base_model_test"] = subset_metrics(base, "p_proxy", bthr)
        res["base_model_test_client_matched"] = subset_metrics(
            base[base["class"] != "utls"], "p_proxy", bthr)
    return res


def analyse_baseline(run: Path) -> dict:
    m = json.loads((run / "metrics.json").read_text())
    pred = pd.read_csv(run / "predictions_test.csv")
    out = {"run": str(run), "feature_group": m["config"].get("feature_group"),
           "drop_rtt": m["config"].get("drop_rtt"), "n_features": m.get("n_features"),
           "test_session": m["split"]["test"]["sessions"], "models": {}}
    for name, res in m["models"].items():
        if "error" in res:
            out["models"][name] = {"error": res["error"]}
            continue
        col = f"p_{name}"
        if col not in pred:
            continue
        thr = (res["test"]["uncalibrated"].get("threshold_selection") or {}).get("threshold")
        out["models"][name] = {
            "test": subset_metrics(pred, col, thr),
            "test_client_matched": subset_metrics(pred[pred["class"] != "utls"], col, thr),
            "fit_seconds": res.get("fit_seconds"),
            "infer_ms_per_flow": res.get("infer_ms_per_flow"),
        }
    return out


def fmt(v, nd=3):
    if v is None:
        return "  n/a"
    if isinstance(v, float):
        return f"{v:.{nd}f}"
    return str(v)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--lora", nargs="*", default=[])
    ap.add_argument("--baseline", nargs="*", default=[])
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    report = {"lora": [], "baseline": []}
    for r in args.lora:
        p = Path(r)
        if (p / "metrics.json").exists():
            report["lora"].append(analyse_lora(p))
    for r in args.baseline:
        p = Path(r)
        if (p / "metrics.json").exists():
            report["baseline"].append(analyse_baseline(p))

    print("=" * 100)
    print("LoRA runs")
    print("=" * 100)
    for r in report["lora"]:
        t, cm = r["test"], r["test_client_matched"]
        print(f"\n{r['run']}")
        print(f"  test={r['test_session']} cal={r['cal_session']} variant={r['prompt_variant']} "
              f"steps={r['optimiser_steps']} train_s={r['train_seconds']:.0f} "
              f"loss {fmt(r['first_loss'])} -> {fmt(r['final_loss'])}")
        print(f"  adapter  full test (n={t['n']}, {t['positives']}+/{t['negatives']}-): "
              f"AUC={fmt(t['scores']['roc_auc'])} PR={fmt(t['scores']['pr_auc'])} "
              f"Brier={fmt(t['scores']['brier'])}")
        if "at_threshold" in t:
            a = t["at_threshold"]
            print(f"            @cal-thr={fmt(a['threshold'],4)} FPR={fmt(a['fpr'])} "
                  f"TPR={fmt(a['tpr'])} F1={fmt(a['f1'])} acc={fmt(a['accuracy'])} "
                  f"cm={a['confusion_matrix']}")
        print(f"            client-matched (n={cm['n']}): AUC={fmt(cm['scores'].get('roc_auc'))}")
        if "base_model_test" in r:
            b = r["base_model_test"]
            bcm = r["base_model_test_client_matched"]
            print(f"  base     full test: AUC={fmt(b['scores']['roc_auc'])} "
                  f"PR={fmt(b['scores']['pr_auc'])} | client-matched "
                  f"AUC={fmt(bcm['scores'].get('roc_auc'))}")
        print(f"  inference {fmt(r['inference_flows_per_s'],2)} flows/s, "
              f"peak RSS {r['peak_rss_mb']:.0f} MiB")

    print("\n" + "=" * 100)
    print("Baseline runs")
    print("=" * 100)
    for r in report["baseline"]:
        print(f"\n{r['run']}  features={r['feature_group']} drop_rtt={r['drop_rtt']} "
              f"n_features={r['n_features']} test={r['test_session']}")
        for name, res in r["models"].items():
            if "error" in res:
                print(f"  {name:16s} ERROR {res['error']}")
                continue
            t, cm = res["test"], res["test_client_matched"]
            a = t.get("at_threshold", {})
            print(f"  {name:16s} AUC={fmt(t['scores']['roc_auc'])} "
                  f"PR={fmt(t['scores']['pr_auc'])} | @cal-thr FPR={fmt(a.get('fpr'))} "
                  f"TPR={fmt(a.get('tpr'))} F1={fmt(a.get('f1'))} | client-matched "
                  f"AUC={fmt(cm['scores'].get('roc_auc'))} | "
                  f"{fmt(res.get('infer_ms_per_flow'),2)} ms/flow")

    if args.out:
        common.write_json(Path(args.out), report)
        print("\nwrote", args.out)


if __name__ == "__main__":
    main()
