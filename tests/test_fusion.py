"""Fusion of language-model and tabular scores."""
from __future__ import annotations

import fusion_compare as fc
import numpy as np
import pandas as pd


def _frame():
    return pd.DataFrame({
        "experiment_id": ["e1", "e1", "e2", "e2"],
        "flow_id": [0, 1, 0, 1],
        "is_proxy": [1, 0, 1, 0],
        "class": ["reality", "https", "reality", "https"],
        "p_proxy": [0.9, 0.1, 0.8, 0.2],
        "p_logreg": [0.7, 0.3, 0.6, 0.4],
    })


def test_metrics_perfect_and_degenerate():
    y = np.array([1, 0, 1, 0])
    assert fc.metrics(y, np.array([0.9, 0.1, 0.8, 0.2]))["roc_auc"] == 1.0
    assert fc.metrics(np.zeros(4, dtype=int), np.array([0.1, 0.2, 0.3, 0.4]))["roc_auc"] is None


def test_fuse_keeps_shared_flows_and_ranks():
    df = fc.fuse(_frame(), _frame(), "p_logreg")
    assert len(df) == 4
    assert "rank_fusion" in df and "prob_fusion" in df
    assert df["rank_fusion"].between(0, 1).all()
    # Both detectors rank the proxy flows above the benign ones.
    assert df.loc[df["is_proxy"] == 1, "rank_fusion"].min() > df.loc[df["is_proxy"] == 0, "rank_fusion"].max()


def test_fuse_rejects_disjoint_runs():
    tab = _frame().assign(experiment_id=lambda d: d["experiment_id"] + "-other")
    try:
        fc.fuse(_frame(), tab, "p_logreg")
    except SystemExit as exc:
        assert "share no flows" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected SystemExit")
