"""Shared evaluation utilities: splits, leakage, calibration, thresholds."""
from __future__ import annotations

import common
import numpy as np
import pandas as pd


def _df() -> pd.DataFrame:
    rows = []
    for si, session in enumerate(("s1", "s2", "s3")):
        for i in range(6):
            proxy = int(i >= 3)
            rows.append({
                "experiment_id": f"{session}-e{i // 3}",
                "flow_id": i,
                "session_id": session,
                "label": "proxy" if proxy else "benign",
                "class": "reality" if proxy else "https",
                "workload": "web" if i % 2 else "api",
                "is_proxy": proxy,
                "packets": 10 + i + 100 * si,
                "bytes_up": 100 + i + 100 * si,
                "bytes_down": 1000 + i + 1000 * si,
                "duration_ms": 10.0 + i + si,
                "sequence_json": f"[{i},{si}]",
            })
    return pd.DataFrame(rows)


def test_make_split_holds_out_sessions():
    split = common.make_split(_df(), test_session="s3", cal_session="s1")
    assert split.train_sessions == ["s2"]
    assert set(split.train["session_id"]) == {"s2"}
    assert set(split.test["session_id"]) == {"s3"}
    assert set(split.cal["session_id"]) == {"s1"}


def test_resolve_session_by_suffix():
    assert common.resolve_session("s2", ["s1", "s2", "s3"]) == "s2"


def test_leakage_check_clean_split():
    split = common.make_split(_df(), test_session="s3", cal_session="s1")
    report = common.check_leakage(split)
    assert report["session_overlap"] == []
    assert report["exact_flow_duplicates_train_test"] == 0


def test_score_metrics_and_threshold():
    rng = np.random.default_rng(0)
    y = rng.integers(0, 2, size=200)
    p = np.clip(0.7 * y + rng.normal(0, 0.2, size=200), 0, 1)
    metrics = common.score_metrics(y, p)
    assert metrics["roc_auc"] > 0.5
    assert metrics["ece"] is not None  # 200 samples is enough for 10 bins
    thr = common.threshold_at_fpr(y, p, target_fpr=0.1)
    assert 0 <= thr["achieved_cal_fpr"] <= 0.1


def test_threshold_without_negatives():
    thr = common.threshold_at_fpr(np.ones(5, dtype=int), np.ones(5), target_fpr=0.01)
    assert thr["threshold"] is None


def test_calibrator_isotonic_and_platt():
    rng = np.random.default_rng(0)
    y = rng.integers(0, 2, size=100)
    p = np.clip(0.5 + 0.3 * (2 * y - 1) + rng.normal(0, 0.1, size=100), 0.01, 0.99)
    iso, info = common.fit_calibrator(y, p, method="isotonic")
    assert info["method"] == "isotonic"
    assert len(common.apply_calibrator(iso, p)) == len(p)

    small_y, small_p = y[:20], p[:20]
    cal, info = common.fit_calibrator(small_y, small_p, method="auto")
    assert info["method"] in ("platt", "none")
    assert len(common.apply_calibrator(cal, p)) == len(p)


def test_ece_none_when_too_few_samples():
    y = np.array([0, 1, 0, 1])
    p = np.array([0.1, 0.9, 0.2, 0.8])
    assert common.expected_calibration_error(y, p) is None
