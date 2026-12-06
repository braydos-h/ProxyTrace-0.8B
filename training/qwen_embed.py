#!/usr/bin/env python3
"""Extract Qwen3.5-0.8B hidden-state embeddings and zero-shot label readouts."""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from transformers import AutoModelForImageTextToText, AutoTokenizer

from proxytrace.features.prompt import flow_to_text, prompt_text

ROOT = Path(__file__).resolve().parents[1]
LABELS = ["benign", "proxy", "vpn", "unknown"]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--features", default="datasets/features/pilot-v1/flows.parquet")
    parser.add_argument("--model", default="models/Qwen3.5-0.8B")
    parser.add_argument("--out", default="datasets/features/qwen-v1")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--max-seq", type=int, default=24)
    args = parser.parse_args()

    df = pd.read_parquet(ROOT / args.features if not Path(args.features).is_absolute() else args.features)
    if args.limit:
        df = df.head(args.limit)
    outdir = ROOT / args.out
    outdir.mkdir(parents=True, exist_ok=True)

    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForImageTextToText.from_pretrained(
        args.model, dtype=torch.float32, low_cpu_mem_usage=True
    )
    model.eval()
    label_ids = {lab: tokenizer.encode(lab, add_special_tokens=False)[0] for lab in LABELS}
    print("label token ids", label_ids)

    embs = []
    probs = []
    rows = []
    start = time.time()
    for i, row in df.iterrows():
        text = prompt_text(row.to_dict(), tokenizer, max_seq=args.max_seq)
        inputs = tokenizer(text, return_tensors="pt", truncation=True, max_length=768)
        with torch.inference_mode():
            out = model(**inputs, output_hidden_states=True)
        hidden = out.hidden_states[-1][0, -1].float().numpy()
        logits = out.logits[0, -1].float()
        lid = torch.tensor([label_ids[l] for l in LABELS])
        p = torch.softmax(logits[lid], dim=-1).numpy()
        embs.append(hidden)
        probs.append(p)
        rows.append({
            "experiment_id": row["experiment_id"],
            "flow_id": int(row["flow_id"]),
            "session_id": row["session_id"],
            "class": row["class"],
            "label": row["label"],
            "workload": row["workload"],
            "fingerprint": row["fingerprint"],
            "netem": row["netem"],
            "is_proxy": int(row["is_proxy"]),
            "prompt_tokens": int(inputs["input_ids"].shape[1]),
        })
        if (i + 1) % 10 == 0:
            print(f"{i+1}/{len(df)} elapsed={time.time()-start:.1f}s", flush=True)

    np.save(outdir / "embeddings.npy", np.stack(embs))
    np.save(outdir / "label_probs.npy", np.stack(probs))
    pd.DataFrame(rows).to_parquet(outdir / "meta.parquet", index=False)
    (outdir / "config.json").write_text(json.dumps({
        "model": args.model,
        "features": args.features,
        "labels": LABELS,
        "label_token_ids": label_ids,
        "max_seq": args.max_seq,
        "n": len(rows),
        "embedding_dim": int(embs[0].shape[0]),
        "elapsed_s": time.time() - start,
    }, indent=2) + "\n")
    print("wrote", outdir, "n=", len(rows), "dim=", embs[0].shape[0])


if __name__ == "__main__":
    main()
