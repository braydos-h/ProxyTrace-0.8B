"""Operational analysis: base rate, FPPM, risk-coverage, failure taxonomy."""
from __future__ import annotations

import numpy as np
import operational_analysis as op


def test_precision_at_prevalence_monotone():
    # A perfect-ranking detector with a non-zero FPR loses precision fast.
    p_low = op.precision_at_prevalence(tpr=1.0, fpr=0.038, prevalence=1e-4)
    p_mid = op.precision_at_prevalence(tpr=1.0, fpr=0.038, prevalence=1e-2)
    p_high = op.precision_at_prevalence(tpr=1.0, fpr=0.038, prevalence=0.5)
    assert p_low < p_mid < p_high
    assert p_low == 0.0001 / (0.0001 + 0.9999 * 0.038)


def test_precision_edge_cases():
    assert op.precision_at_prevalence(1.0, 0.0, 1e-4) == 1.0
    assert op.precision_at_prevalence(0.0, 1.0, 0.5) == 0.0
    assert op.precision_at_prevalence(0.0, 0.0, 0.5) == 0.0


def test_fppm():
    assert op.fppm(0.0) == 0.0
    assert op.fppm(1e-6) == 1.0
    assert op.fppm(1.0) == 1_000_000.0


def test_risk_coverage_keeps_confident_first():
    y = np.array([1, 0, 1, 0])
    p = np.array([0.99, 0.51, 0.02, 0.49])  # last two are wrong
    curve = op.risk_coverage(y, p, n_points=5)
    assert curve[0]["coverage"] == 0.25 and curve[0]["accuracy"] == 1.0
    assert curve[-1]["coverage"] == 1.0
    assert curve[-1]["accuracy"] == 0.5


def test_taxonomy_counts_errors():
    rows = {
        "y": np.array([1, 0, 1, 0]),
        "p": np.array([0.9, 0.8, 0.2, 0.1]),
        "class": ["reality", "utls", "reality", "https"],
        "workload": ["web", "web", "api", "api"],
        "session": ["s"] * 4,
        "experiment": ["e"] * 4,
    }
    t = op.taxonomy(rows, threshold=0.5)
    assert t["errors"] == 2
    assert t["counts"] == {"false_negative:reality": 1, "false_positive:utls": 1}
    assert {i["kind"] for i in t["items"]} == {"false_positive", "false_negative"}


def test_session_aggregation_flags_any_flow():
    rows = {
        "y": np.array([1, 0]),
        "p": np.array([0.9, 0.2]),
        "class": ["reality", "https"],
        "workload": ["web", "web"],
        "session": ["s1", "s1"],
        "experiment": ["e1", "e2"],
    }
    agg = op.session_aggregation(rows, threshold=0.5)["s1"]
    assert agg["flows"] == 2 and agg["flagged"] == 1
    assert agg["any_flagged"] is True
