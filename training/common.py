"""Shared evaluation utilities: session splits, metrics, calibration, bootstrap CIs.

Used by `train_qwen_lora.py` and `baseline_fold.py` so that the language model
and the conventional baselines are scored by exactly the same code on exactly
the same splits.
"""
from __future__ import annotations

import json
import platform
import resource
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    balanced_accuracy_score,
    brier_score_loss,
    confusion_matrix,
    roc_auc_score,
)

ROOT = Path(__file__).resolve().parents[1]

# Columns that identify the capture, the ground truth or the experimental
# condition. They must never reach a model as a feature.
ID_COLS = {
    "experiment_id", "flow_id", "session_id", "vantage", "label", "class",
    "workload", "mode", "fingerprint", "netem", "is_proxy", "proto",
    "client_port", "server_port", "sequence_json", "missing_json",
    "tls_parse_error", "tls_tls_parse_error", "handshake_complete",
}
CAT_COLS = [
    "tls_tls_version", "tls_alpn", "tls_server_alpn", "tls_server_cipher",
    "tls_server_tls_version", "tls_ja3", "tls_ja4",
]


# --------------------------------------------------------------------------- #
# Splits
# --------------------------------------------------------------------------- #
def resolve_session(name: str, sessions: list[str]) -> str:
    """Resolve a session by exact id or by unique suffix (e.g. `matched-chrome`)."""
    if name in sessions:
        return name
    hits = [s for s in sessions if s.endswith(name)]
    if len(hits) == 1:
        return hits[0]
    if not hits:
        raise SystemExit(f"session {name!r} not found. available: {sessions}")
    raise SystemExit(f"session {name!r} is ambiguous: {hits}")


@dataclass
class Split:
    train_sessions: list[str]
    cal_session: str | None
    test_session: str
    train: pd.DataFrame
    cal: pd.DataFrame
    test: pd.DataFrame

    def summary(self) -> dict:
        def counts(df: pd.DataFrame) -> dict:
            y = df["is_proxy"].to_numpy()
            return {
                "n": int(len(df)),
                "positives": int(y.sum()),
                "negatives": int((1 - y).sum()),
                "sessions": sorted(df["session_id"].unique().tolist()),
                "experiments": int(df["experiment_id"].nunique()),
                "by_class": {k: int(v) for k, v in sorted(df["class"].value_counts().items())},
                "by_workload": {k: int(v) for k, v in sorted(df["workload"].value_counts().items())},
            }
        return {
            "train": counts(self.train),
            "calibration": counts(self.cal),
            "test": counts(self.test),
        }


def make_split(df: pd.DataFrame, test_session: str, cal_session: str | None,
               max_train: int = 0, seed: int = 0) -> Split:
    sessions = sorted(df["session_id"].unique())
    test_session = resolve_session(test_session, sessions)
    cal_session = resolve_session(cal_session, sessions) if cal_session else None
    if cal_session == test_session:
        raise SystemExit("calibration session must differ from the test session")
    train_sessions = [s for s in sessions if s not in {test_session, cal_session}]
    if not train_sessions:
        raise SystemExit("no training sessions left after removing test/calibration")
    train = df[df["session_id"].isin(train_sessions)].copy()
    cal = df[df["session_id"] == cal_session].copy() if cal_session else df.iloc[0:0].copy()
    test = df[df["session_id"] == test_session].copy()
    if max_train and len(train) > max_train:
        rng = np.random.default_rng(seed)
        # Stratified subsample so the class balance is preserved.
        idx = []
        for y in (0, 1):
            pool = np.flatnonzero(train["is_proxy"].to_numpy() == y)
            take = int(round(max_train * len(pool) / len(train)))
            idx.extend(rng.choice(pool, size=min(take, len(pool)), replace=False).tolist())
        train = train.iloc[sorted(idx)].copy()
    return Split(train_sessions, cal_session, test_session, train, cal, test)


def check_leakage(split: Split) -> dict:
    """Report overlap that would invalidate a held-out claim."""
    tr_exp = set(split.train["experiment_id"])
    te_exp = set(split.test["experiment_id"])
    ca_exp = set(split.cal["experiment_id"])
    # A flow fingerprint used to detect near-duplicate captures across splits.
    def key(row) -> tuple:
        return (int(row["packets"]), int(row["bytes_up"]), int(row["bytes_down"]),
                round(float(row["duration_ms"]), 1), str(row["sequence_json"])[:120])
    tr_keys = {key(r) for _, r in split.train.iterrows()}
    te_keys = {key(r) for _, r in split.test.iterrows()}
    ca_keys = {key(r) for _, r in split.cal.iterrows()}
    return {
        "session_overlap": sorted(set(split.train["session_id"]) & set(split.test["session_id"])),
        "experiment_overlap_train_test": sorted(tr_exp & te_exp),
        "experiment_overlap_train_cal": sorted(tr_exp & ca_exp),
        "exact_flow_duplicates_train_test": len(tr_keys & te_keys),
        "exact_flow_duplicates_train_cal": len(tr_keys & ca_keys),
        "cal_test_workload_overlap": sorted(
            set(split.cal["workload"]) & set(split.test["workload"])),
        "test_workloads_absent_from_train": sorted(
            set(split.test["workload"]) - set(split.train["workload"])),
    }


# --------------------------------------------------------------------------- #
# Metrics
# --------------------------------------------------------------------------- #
def expected_calibration_error(y: np.ndarray, p: np.ndarray, bins: int = 10) -> float | None:
    if len(y) < 2 * bins:
        return None  # too few samples for a binned estimate
    edges = np.linspace(0.0, 1.0, bins + 1)
    total = 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        mask = (p >= lo) & (p < hi if hi < 1.0 else p <= hi)
        if not mask.any():
            continue
        total += mask.mean() * abs(float(y[mask].mean()) - float(p[mask].mean()))
    return float(total)


def _safe(fn, *args):
    try:
        v = fn(*args)
        return None if v is None or (isinstance(v, float) and not np.isfinite(v)) else float(v)
    except Exception:
        return None


def threshold_metrics(y: np.ndarray, p: np.ndarray, thr: float) -> dict:
    pred = (p >= thr).astype(int)
    tn, fp, fn, tp = (int(v) for v in confusion_matrix(y, pred, labels=[0, 1]).ravel())
    n = len(y)
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = (2 * prec * rec / (prec + rec)) if prec is not None and rec is not None and (prec + rec) else None
    fpr = fp / (fp + tn) if fp + tn else None
    spec = tn / (tn + fp) if tn + fp else None
    return {
        "threshold": float(thr),
        "accuracy": _safe(lambda: (tp + tn) / n),
        "balanced_accuracy": _safe(balanced_accuracy_score, y, pred),
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "tpr": rec,
        "fpr": fpr,
        "fnr": (fn / (tp + fn)) if tp + fn else None,
        "specificity": spec,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "predicted_positive_rate": float(pred.mean()),
    }


def score_metrics(y: np.ndarray, p: np.ndarray) -> dict:
    both = len(set(y.tolist())) > 1
    ece = expected_calibration_error(y, p)
    return {
        "n": int(len(y)),
        "positives": int(y.sum()),
        "negatives": int((1 - y).sum()),
        "roc_auc": _safe(roc_auc_score, y, p) if both else None,
        "pr_auc": _safe(average_precision_score, y, p) if both else None,
        "brier": _safe(brier_score_loss, y, p),
        "ece": ece,
        "ece_note": None if ece is not None else
        "not computed: fewer than 20 samples, a 10-bin estimate is not meaningful",
        "mean_score": float(np.mean(p)),
        "score_std": float(np.std(p)),
    }


def threshold_at_fpr(y: np.ndarray, p: np.ndarray, target_fpr: float = 0.01) -> dict:
    """Smallest threshold whose empirical FPR on this (calibration) set is <= target."""
    neg = p[y == 0]
    if len(neg) == 0:
        return {"threshold": None, "target_fpr": target_fpr, "achieved_cal_fpr": None,
                "n_negatives": 0, "resolution_floor": None,
                "note": "no negatives in the calibration set; threshold undefined"}
    srt = np.sort(neg)
    # Number of negatives allowed to be flagged.
    allowed = int(np.floor(target_fpr * len(neg)))
    if allowed >= len(neg):
        thr = float(srt[0]) - 1e-9
    else:
        thr = float(srt[len(neg) - allowed - 1]) + 1e-9 if allowed > 0 else float(srt[-1]) + 1e-9
    achieved = float((neg >= thr).mean())
    return {
        "threshold": thr,
        "target_fpr": target_fpr,
        "achieved_cal_fpr": achieved,
        "n_negatives": int(len(neg)),
        "resolution_floor": float(1.0 / len(neg)),
        "note": ("the smallest non-zero FPR resolvable on this calibration set is "
                 f"1/{len(neg)} = {1.0/len(neg):.4f}"),
    }


def cluster_bootstrap(y: np.ndarray, p: np.ndarray, groups: np.ndarray, thr: float,
                      n_boot: int = 2000, seed: int = 0) -> dict:
    """Bootstrap CIs resampling capture experiments (clusters), not flows.

    Flows from one capture are correlated, so a flow-level bootstrap would
    understate uncertainty.
    """
    uniq = np.unique(groups)
    if len(uniq) < 4 or len(set(y.tolist())) < 2:
        return {"note": "too few clusters/classes for a cluster bootstrap", "n_clusters": int(len(uniq))}
    rng = np.random.default_rng(seed)
    idx_by_group = {g: np.flatnonzero(groups == g) for g in uniq}
    keys = ["roc_auc", "pr_auc", "f1", "tpr", "fpr", "precision", "accuracy"]
    acc = {k: [] for k in keys}
    for _ in range(n_boot):
        pick = rng.choice(uniq, size=len(uniq), replace=True)
        idx = np.concatenate([idx_by_group[g] for g in pick])
        yb, pb = y[idx], p[idx]
        if len(set(yb.tolist())) < 2:
            continue
        sm = score_metrics(yb, pb)
        tm = threshold_metrics(yb, pb, thr)
        acc["roc_auc"].append(sm["roc_auc"])
        acc["pr_auc"].append(sm["pr_auc"])
        for k in ("f1", "tpr", "fpr", "precision", "accuracy"):
            acc[k].append(tm[k])
    out = {"n_clusters": int(len(uniq)), "n_boot": int(n_boot), "ci_level": 0.95}
    for k, vals in acc.items():
        vals = np.array([v for v in vals if v is not None], dtype=float)
        if len(vals) < 50:
            out[k] = None
            continue
        out[k] = {
            "lo": float(np.percentile(vals, 2.5)),
            "hi": float(np.percentile(vals, 97.5)),
            "boot_mean": float(vals.mean()),
        }
    return out


# --------------------------------------------------------------------------- #
# Calibration
# --------------------------------------------------------------------------- #
def fit_calibrator(y_cal: np.ndarray, p_cal: np.ndarray, method: str = "auto") -> tuple[object, dict]:
    """Fit a probability calibrator on the calibration split only."""
    n_pos, n_neg = int((y_cal == 1).sum()), int((y_cal == 0).sum())
    info = {"method": None, "n_cal": int(len(y_cal)), "n_pos": n_pos, "n_neg": n_neg}
    if method == "none":
        info["method"] = "none"
        return None, info
    if n_pos == 0 or n_neg == 0:
        info["method"] = "none"
        info["reason"] = "calibration set does not contain both classes"
        return None, info
    if method in ("auto", "isotonic"):
        # Isotonic regression needs enough points per class to be meaningful.
        if method == "isotonic" or min(n_pos, n_neg) >= 20:
            iso = IsotonicRegression(out_of_bounds="clip")
            iso.fit(p_cal, y_cal)
            info["method"] = "isotonic"
            return iso, info
        info["reason"] = (f"isotonic rejected: min(n_pos, n_neg)={min(n_pos, n_neg)} < 20; "
                          "falling back to Platt scaling on the logit of the score")
    # Platt scaling on the logit of the score: stable with few samples.
    eps = 1e-6
    z = np.log(np.clip(p_cal, eps, 1 - eps) / (1 - np.clip(p_cal, eps, 1 - eps))).reshape(-1, 1)
    lr = LogisticRegression(C=1.0, max_iter=1000)
    lr.fit(z, y_cal)
    info["method"] = "platt"
    info["platt_coef"] = float(lr.coef_[0][0])
    info["platt_intercept"] = float(lr.intercept_[0])
    return lr, info


def apply_calibrator(cal, p: np.ndarray) -> np.ndarray:
    if cal is None:
        return np.asarray(p, dtype=float)
    if isinstance(cal, IsotonicRegression):
        return np.asarray(cal.predict(p), dtype=float)
    eps = 1e-6
    pc = np.clip(np.asarray(p, dtype=float), eps, 1 - eps)
    z = np.log(pc / (1 - pc)).reshape(-1, 1)
    return cal.predict_proba(z)[:, 1]


# --------------------------------------------------------------------------- #
# Environment / provenance
# --------------------------------------------------------------------------- #
def environment_info() -> dict:
    import torch
    info = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "processor": platform.processor(),
        "cpu_count": __import__("os").cpu_count(),
        "torch": torch.__version__,
        "torch_threads": torch.get_num_threads(),
        "cuda_available": bool(torch.cuda.is_available()),
        "cuda_device": torch.cuda.get_device_name(0) if torch.cuda.is_available() else None,
        "mps_available": bool(getattr(torch.backends, "mps", None) and torch.backends.mps.is_available()),
    }
    for mod in ("transformers", "peft", "numpy", "pandas", "sklearn", "accelerate", "safetensors"):
        try:
            info[mod] = __import__(mod).__version__
        except Exception:
            info[mod] = None
    try:
        out = subprocess.run(["free", "-m"], capture_output=True, text=True, timeout=10).stdout
        info["mem_total_mb"] = int(out.splitlines()[1].split()[1])
    except Exception:
        info["mem_total_mb"] = None
    try:
        with open("/proc/cpuinfo") as fh:
            for line in fh:
                if line.startswith("model name"):
                    info["cpu_model"] = line.split(":", 1)[1].strip()
                    break
    except Exception:
        pass
    return info


def peak_rss_mb() -> float:
    """Peak resident set size of this process in MiB."""
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


def model_provenance(model_path: str) -> dict:
    """Identify the exact base-model revision and weight files that were used.

    The revision is read from the Hugging Face download cache when the model was
    fetched with `huggingface_hub`; otherwise it is reported as unknown rather
    than guessed.
    """
    p = Path(model_path)
    info: dict = {"path": str(model_path), "exists": p.exists()}
    if not p.exists():
        return info
    cfg = p / "config.json"
    if cfg.exists():
        try:
            c = json.loads(cfg.read_text())
            info["architectures"] = c.get("architectures")
            info["model_type"] = c.get("model_type")
            info["config_transformers_version"] = c.get("transformers_version")
        except Exception:
            pass
    revs = set()
    trees = p / ".cache" / "huggingface" / "trees"
    if trees.is_dir():
        for f in trees.glob("*.json"):
            revs.add(f.stem)
    info["hf_revisions_in_cache"] = sorted(revs)
    info["revision"] = sorted(revs)[-1] if len(revs) == 1 else (
        sorted(revs)[-1] if revs else None)
    if len(revs) > 1:
        info["revision_note"] = "multiple revisions present in the download cache"
    weights = sorted(f.name for f in p.glob("*.safetensors"))
    info["weight_files"] = weights
    info["weight_bytes"] = sum((p / w).stat().st_size for w in weights)
    return info


def write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, default=str) + "\n")
