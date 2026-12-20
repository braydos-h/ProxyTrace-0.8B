#!/usr/bin/env python3
"""1D CNN and tiny Transformer baselines on the packet sequence.

Sequence input per flow: up to 24 packets of (direction, log size, log
inter-arrival). Same session fold as baseline_fold.py. CPU only.

Usage::

    .venv/bin/python training/train_neural_baselines.py \
        --features datasets/features/vps-v2/flows.parquet \
        --test-session s3-wan30 --cal-session s1-lan --out experiments/neural-early
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "training"))
import common  # noqa: E402

MAX_SEQ = 24


def encode_sequences(df: pd.DataFrame) -> np.ndarray:
    out = np.zeros((len(df), MAX_SEQ, 3), dtype=np.float32)
    for i, raw in enumerate(df["sequence_json"]):
        seq = json.loads(raw)[:MAX_SEQ]
        for j, item in enumerate(seq):
            out[i, j, 0] = float(item["dir"])
            out[i, j, 1] = np.log1p(min(float(item["size"]), 2000.0))
            out[i, j, 2] = np.log1p(min(float(item["dt_ms"]), 5000.0))
    return out


class CNN(nn.Module):
    def __init__(self) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Conv1d(3, 32, 3, padding=1), nn.ReLU(),
            nn.Conv1d(32, 32, 3, padding=1), nn.ReLU(),
            nn.AdaptiveMaxPool1d(1), nn.Flatten(),
            nn.Linear(32, 1),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x.transpose(1, 2)).squeeze(-1)


class TinyTransformer(nn.Module):
    def __init__(self, d: int = 32, heads: int = 4, layers: int = 2) -> None:
        super().__init__()
        self.proj = nn.Linear(3, d)
        self.pos = nn.Parameter(torch.zeros(1, MAX_SEQ, d))
        enc = nn.TransformerEncoderLayer(d, heads, 64, dropout=0.1, batch_first=True)
        self.enc = nn.TransformerEncoder(enc, layers)
        self.head = nn.Linear(d, 1)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = self.enc(self.proj(x) + self.pos).mean(dim=1)
        return self.head(h).squeeze(-1)


def train_eval(model, Xtr, ytr, Xte, yte, epochs: int = 60, seed: int = 0) -> dict:
    torch.manual_seed(seed)
    opt = torch.optim.AdamW(model.parameters(), lr=3e-3, weight_decay=1e-2)
    loss_fn = nn.BCEWithLogitsLoss()
    xt = torch.from_numpy(Xtr)
    yt = torch.from_numpy(ytr.astype(np.float32))
    for _ in range(epochs):
        model.train()
        opt.zero_grad()
        loss = loss_fn(model(xt), yt)
        loss.backward()
        opt.step()
    model.eval()
    t0 = time.perf_counter()
    with torch.no_grad():
        p = torch.sigmoid(model(torch.from_numpy(Xte))).numpy()
    infer_ms = 1000.0 * (time.perf_counter() - t0) / max(len(Xte), 1)
    return {
        "roc_auc": float(roc_auc_score(yte, p)) if len(set(yte.tolist())) > 1 else None,
        "pr_auc": float(average_precision_score(yte, p)) if len(set(yte.tolist())) > 1 else None,
        "infer_ms_per_flow": round(infer_ms, 4),
        "final_loss": float(loss.item()),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--features", default="datasets/features/vps-v2/flows.parquet")
    ap.add_argument("--test-session", default="s3-wan30")
    ap.add_argument("--cal-session", default="s1-lan")
    ap.add_argument("--epochs", type=int, default=60)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    df = pd.read_parquet(args.features)
    split = common.make_split(df, args.test_session, args.cal_session, seed=args.seed)
    Xtr = encode_sequences(split.train)
    Xte = encode_sequences(split.test)
    ytr = split.train["is_proxy"].to_numpy()
    yte = split.test["is_proxy"].to_numpy()
    print(json.dumps(split.summary(), default=str)[:400])

    results = {}
    for name, model in (("cnn", CNN()), ("tiny_transformer", TinyTransformer())):
        results[name] = train_eval(model, Xtr, ytr, Xte, yte, args.epochs, args.seed)
        print(name, results[name])

    outdir = Path(args.out) if args.out else ROOT / "experiments" / f"neural-{time.strftime('%Y%m%d-%H%M%S')}"
    outdir.mkdir(parents=True, exist_ok=True)
    payload = {
        "created_utc": common.datetime.now(common.UTC).isoformat(),
        "config": vars(args),
        "split": split.summary(),
        "leakage_check": common.check_leakage(split),
        "results": results,
        "note": "test sessions have 12 flows per class; treat as a sanity check, not a performance claim",
    }
    common.write_json(outdir / "metrics.json", payload)
    print("wrote", outdir)


if __name__ == "__main__":
    main()
