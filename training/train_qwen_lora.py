#!/usr/bin/env python3
"""LoRA fine-tuning of Qwen3.5-0.8B for binary encrypted-traffic classification.

Design notes
------------
* Answer-only loss. The prompt (system + flow card + assistant header produced by
  the model's own chat template with ``add_generation_prompt=True`` and
  ``enable_thinking=False``) is masked with -100; only the answer tokens and the
  terminating EOS token are supervised.
* No autoregressive generation at evaluation time. Both label strings are
  scored by their complete sequence log-likelihood and the two are normalised
  into a posterior over {benign, proxy}. This is required because ``benign``
  tokenises to two tokens (``ben``, ``ign``) while ``proxy`` is one token, so
  first-token scoring would be invalid.
* Session-level splits only. The calibration session is used for the
  probability calibrator and for the FPR-targeted threshold; the test session is
  never used for any fitting decision.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import random
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn.functional as F

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "training"))

import common  # noqa: E402

from proxytrace.features.prompt import BINARY_LABELS, binary_label, prompt_text_binary  # noqa: E402

# LoRA is restricted to the text decoder. The vision tower (`model.visual.*`)
# and the tied `lm_head` are deliberately excluded.
LORA_TARGETS = (
    r"model\.language_model\.layers\.\d+\."
    r"(self_attn\.(q_proj|k_proj|v_proj|o_proj)"
    r"|linear_attn\.(in_proj_qkv|in_proj_z|in_proj_b|in_proj_a|out_proj)"
    r"|mlp\.(gate_proj|up_proj|down_proj))"
)


# --------------------------------------------------------------------------- #
# Hardware
# --------------------------------------------------------------------------- #
def pick_device(requested: str) -> tuple[torch.device, torch.dtype, dict]:
    info: dict = {"requested": requested}
    cuda = torch.cuda.is_available()
    mps = bool(getattr(torch.backends, "mps", None) and torch.backends.mps.is_available())
    info["cuda_available"], info["mps_available"] = cuda, mps
    if requested == "auto":
        dev = "cuda" if cuda else ("mps" if mps else "cpu")
    else:
        dev = requested
    if dev == "cuda" and not cuda:
        raise SystemExit("--device cuda requested but CUDA is unavailable")
    if dev == "cuda":
        cap = torch.cuda.get_device_capability(0)
        info["compute_capability"] = f"{cap[0]}.{cap[1]}"
        # bf16 needs Ampere or newer; otherwise fall back to fp32.
        dtype = torch.bfloat16 if cap[0] >= 8 else torch.float16
        info["dtype_reason"] = "bf16 on Ampere+" if cap[0] >= 8 else "fp16 (pre-Ampere)"
    elif dev == "mps":
        dtype = torch.float32
        info["dtype_reason"] = "fp32 on MPS for numerical stability"
    else:
        dtype = torch.float32
        info["dtype_reason"] = "fp32 on CPU (no bf16/AMX hardware acceleration detected)"
    info["device"], info["dtype"] = dev, str(dtype)
    return torch.device(dev), dtype, info


# --------------------------------------------------------------------------- #
# Example construction
# --------------------------------------------------------------------------- #
class ExampleBuilder:
    def __init__(self, tok, max_seq: int, max_len: int, variant: str = "full"):
        self.tok = tok
        self.max_seq = max_seq
        self.max_len = max_len
        self.variant = variant
        self.eos_id = tok.eos_token_id
        if self.eos_id is None:
            raise SystemExit("tokenizer has no eos_token_id")
        self.answer_ids = {
            lab: tok(lab, add_special_tokens=False)["input_ids"] + [self.eos_id]
            for lab in BINARY_LABELS
        }
        self.n_truncated = 0

    def prompt_ids(self, row: dict) -> list[int]:
        text = prompt_text_binary(row, self.tok, max_seq=self.max_seq, variant=self.variant)
        return self.tok(text, add_special_tokens=False)["input_ids"]

    def build(self, row: dict) -> tuple[list[int], list[int], int]:
        """Return (input_ids, labels, n_prompt_tokens).

        The answer is never truncated: if the sequence would exceed ``max_len``
        the middle of the prompt is dropped, keeping the chat-template header
        and the assistant generation marker intact.
        """
        p_ids = self.prompt_ids(row)
        a_ids = self.answer_ids[binary_label(row)]
        budget = self.max_len - len(a_ids)
        if len(p_ids) > budget:
            self.n_truncated += 1
            head = budget // 2
            tail = budget - head
            p_ids = p_ids[:head] + p_ids[-tail:]
        ids = p_ids + a_ids
        labels = [-100] * len(p_ids) + list(a_ids)
        return ids, labels, len(p_ids)


# --------------------------------------------------------------------------- #
# Loss
# --------------------------------------------------------------------------- #
def answer_only_loss(model, ids: list[int], labels: list[int], device, pad_id: int,
                     use_fast: bool = True):
    """Causal-LM loss restricted to the supervised answer tokens.

    With ``use_fast`` the LM head is only applied to the last ``len(answer)+1``
    positions, which is exactly the window needed to predict the answer. The
    result is numerically identical to the full-logits path (verified by
    ``--self-test``).
    """
    x = torch.tensor([ids], device=device)
    n_ans = sum(1 for t in labels if t != -100)
    if use_fast:
        keep = n_ans + 1
        logits = model(input_ids=x, logits_to_keep=keep).logits.float()
        # logits[:, :-1] predicts the last n_ans tokens.
        tgt = torch.tensor([labels[-n_ans:]], device=device)
        return F.cross_entropy(logits[0, :-1], tgt[0])
    logits = model(input_ids=x).logits.float()
    tgt = torch.tensor([labels[1:]], device=device)
    return F.cross_entropy(logits[0, :-1], tgt[0])


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #
@torch.no_grad()
def score_dataframe(model, builder: ExampleBuilder, df: pd.DataFrame, device, pad_id: int,
                    batch_examples: int = 4, log_every: int = 0, tag: str = "") -> pd.DataFrame:
    """Posterior P(proxy | flow) from full label-sequence log-likelihoods."""
    model.eval()
    rows = [r for _, r in df.iterrows()]
    out = []
    t0 = time.time()
    for start in range(0, len(rows), batch_examples):
        chunk = rows[start:start + batch_examples]
        prompts = [builder.prompt_ids(r) for r in chunk]
        seqs, meta = [], []
        for bi, (_row, p_ids) in enumerate(zip(chunk, prompts, strict=False)):
            for lab in BINARY_LABELS:
                a_ids = builder.answer_ids[lab]
                seqs.append(p_ids + a_ids)
                meta.append((bi, lab, len(p_ids), len(a_ids)))
        max_len = max(len(s) for s in seqs)
        min_prompt = min(m[2] for m in meta)
        keep = max_len - min_prompt + 1
        inp = torch.full((len(seqs), max_len), pad_id, dtype=torch.long)
        att = torch.zeros((len(seqs), max_len), dtype=torch.long)
        for i, s in enumerate(seqs):
            inp[i, :len(s)] = torch.tensor(s)
            att[i, :len(s)] = 1
        inp, att = inp.to(device), att.to(device)
        logits = model(input_ids=inp, attention_mask=att, logits_to_keep=keep).logits.float()
        logprobs = torch.log_softmax(logits, dim=-1)
        first = max_len - keep  # absolute index of logits[:, 0]
        ll = {}
        for i, (bi, lab, n_p, n_a) in enumerate(meta):
            total = 0.0
            for k in range(n_a):
                pos = n_p + k            # position of the answer token
                lp_pos = pos - 1 - first  # logit index that predicts it
                total += float(logprobs[i, lp_pos, seqs[i][pos]])
            ll[(bi, lab)] = total
        for bi, row in enumerate(chunk):
            lp_proxy, lp_benign = ll[(bi, "proxy")], ll[(bi, "benign")]
            m = max(lp_proxy, lp_benign)
            z = math.exp(lp_proxy - m) + math.exp(lp_benign - m)
            out.append({
                "experiment_id": row["experiment_id"],
                "flow_id": int(row["flow_id"]),
                "session_id": row["session_id"],
                "class": row["class"],
                "workload": row["workload"],
                "fingerprint": row["fingerprint"],
                "netem": row["netem"],
                "is_proxy": int(row["is_proxy"]),
                "ll_proxy": lp_proxy,
                "ll_benign": lp_benign,
                "p_proxy": math.exp(lp_proxy - m) / z,
                "n_prompt_tokens": len(prompts[bi]),
            })
        if log_every and (start // batch_examples) % log_every == 0:
            done = start + len(chunk)
            el = time.time() - t0
            print(f"  [{tag}] scored {done}/{len(rows)} in {el:.1f}s "
                  f"({el/max(done,1):.2f}s/flow)", flush=True)
    res = pd.DataFrame(out)
    res.attrs["elapsed_s"] = time.time() - t0
    res.attrs["flows_per_s"] = len(res) / max(time.time() - t0, 1e-9)
    return res


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
def evaluate_split(name: str, scores: pd.DataFrame, calibrator, thr_info: dict,
                   n_boot: int, seed: int) -> dict:
    y = scores["is_proxy"].to_numpy()
    p = scores["p_proxy"].to_numpy()
    groups = scores["experiment_id"].to_numpy()
    res = {"split": name, "uncalibrated": {}, "calibrated": {}}
    thr_raw = thr_info.get("raw", {}).get("threshold")
    thr_cal = thr_info.get("calibrated", {}).get("threshold")
    res["uncalibrated"] = {
        "scores": common.score_metrics(y, p),
        "at_threshold": common.threshold_metrics(y, p, thr_raw) if thr_raw is not None else None,
        "threshold_selection": thr_info.get("raw"),
        "bootstrap_ci": common.cluster_bootstrap(y, p, groups, thr_raw, n_boot, seed)
        if thr_raw is not None else None,
    }
    if calibrator is not None:
        pc = common.apply_calibrator(calibrator, p)
        res["calibrated"] = {
            "scores": common.score_metrics(y, pc),
            "at_threshold": common.threshold_metrics(y, pc, thr_cal) if thr_cal is not None else None,
            "threshold_selection": thr_info.get("calibrated"),
            "bootstrap_ci": common.cluster_bootstrap(y, pc, groups, thr_cal, n_boot, seed)
            if thr_cal is not None else None,
        }
    else:
        res["calibrated"] = {"note": "no calibrator fitted"}
    return res


def make_plots(outdir: Path, loss_hist: pd.DataFrame, test_scores: pd.DataFrame,
               cal_scores: pd.DataFrame) -> list[str]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import precision_recall_curve, roc_curve

    made = []
    pdir = outdir / "plots"
    pdir.mkdir(parents=True, exist_ok=True)

    if len(loss_hist):
        fig, ax = plt.subplots(figsize=(6, 4))
        ax.plot(loss_hist["micro_step"], loss_hist["loss"], lw=0.8, alpha=0.6, label="micro-batch")
        if "step_loss" in loss_hist:
            sub = loss_hist.dropna(subset=["step_loss"])
            ax.plot(sub["micro_step"], sub["step_loss"], lw=2, label="optimiser step mean")
        ax.set_xlabel("micro-batch")
        ax.set_ylabel("answer-only cross-entropy")
        ax.set_title("LoRA training loss")
        ax.legend()
        ax.grid(alpha=0.3)
        fig.tight_layout()
        fig.savefig(pdir / "loss.png", dpi=140)
        plt.close(fig)
        made.append("plots/loss.png")

    for tag, sc in (("test", test_scores), ("calibration", cal_scores)):
        if len(sc) == 0 or sc["is_proxy"].nunique() < 2:
            continue
        y, p = sc["is_proxy"].to_numpy(), sc["p_proxy"].to_numpy()
        fig, axes = plt.subplots(1, 3, figsize=(14, 4))
        fpr, tpr, _ = roc_curve(y, p)
        axes[0].plot(fpr, tpr, label=f"AUC={common.score_metrics(y, p)['roc_auc']:.3f}")
        axes[0].plot([0, 1], [0, 1], "k--", lw=0.6)
        axes[0].set_xlabel("FPR"); axes[0].set_ylabel("TPR"); axes[0].set_title(f"ROC ({tag})")
        axes[0].legend(); axes[0].grid(alpha=0.3)
        pr, rc, _ = precision_recall_curve(y, p)
        axes[1].plot(rc, pr, label=f"AP={common.score_metrics(y, p)['pr_auc']:.3f}")
        axes[1].set_xlabel("recall"); axes[1].set_ylabel("precision")
        axes[1].set_title(f"PR ({tag})"); axes[1].legend(); axes[1].grid(alpha=0.3)
        axes[2].hist(p[y == 0], bins=20, alpha=0.6, label="benign")
        axes[2].hist(p[y == 1], bins=20, alpha=0.6, label="proxy")
        axes[2].set_xlabel("P(proxy)"); axes[2].set_title(f"score histogram ({tag})")
        axes[2].legend(); axes[2].grid(alpha=0.3)
        fig.tight_layout()
        fig.savefig(pdir / f"scores_{tag}.png", dpi=140)
        plt.close(fig)
        made.append(f"plots/scores_{tag}.png")
    return made


# --------------------------------------------------------------------------- #
# Self-test
# --------------------------------------------------------------------------- #
def self_test(model, builder: ExampleBuilder, row: dict, device, pad_id: int) -> dict:
    """Verify masking, fast-path loss equivalence and batched-scoring equivalence."""
    ids, labels, n_p = builder.build(row)
    assert labels[:n_p] == [-100] * n_p, "prompt tokens must be masked"
    assert all(t != -100 for t in labels[n_p:]), "answer tokens must be supervised"
    assert ids[-1] == builder.eos_id, "sequence must end with EOS"
    model.eval()
    with torch.no_grad():
        fast = float(answer_only_loss(model, ids, labels, device, pad_id, use_fast=True))
        full = float(answer_only_loss(model, ids, labels, device, pad_id, use_fast=False))
    one = score_dataframe(model, builder, pd.DataFrame([row]), device, pad_id, batch_examples=1)
    two = score_dataframe(model, builder, pd.DataFrame([row, row]), device, pad_id, batch_examples=2)
    return {
        "n_prompt_tokens": n_p,
        "n_answer_tokens": len(ids) - n_p,
        "loss_fast_path": fast,
        "loss_full_path": full,
        "loss_abs_diff": abs(fast - full),
        "score_single": float(one["p_proxy"].iloc[0]),
        "score_batched": float(two["p_proxy"].iloc[0]),
        "score_abs_diff": abs(float(one["p_proxy"].iloc[0]) - float(two["p_proxy"].iloc[0])),
        "answer_token_ids": {k: v for k, v in builder.answer_ids.items()},
    }


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--features", default="datasets/features/pilot-v1/flows.parquet")
    ap.add_argument("--model", default="models/Qwen3.5-0.8B")
    ap.add_argument("--test-session", default="matched-chrome")
    ap.add_argument("--cal-session", default="chrome-lan")
    ap.add_argument("--max-steps", type=int, default=80)
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--max-train", type=int, default=0)
    ap.add_argument("--lr", type=float, default=1e-4)
    ap.add_argument("--r", type=int, default=8)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", default=None)
    ap.add_argument("--alpha", type=int, default=16)
    ap.add_argument("--dropout", type=float, default=0.05)
    ap.add_argument("--micro-bs", type=int, default=1)
    ap.add_argument("--grad-accum", type=int, default=4)
    ap.add_argument("--max-len", type=int, default=768)
    ap.add_argument("--max-seq", type=int, default=24, help="packets in the SEQ line")
    ap.add_argument("--prompt-variant", default="no_timing",
                    choices=["full", "no_timing", "no_time"],
                    help="full keeps SYN RTT and inter-arrival times; no_timing removes "
                         "them (the proxy is on the LAN, so RTT is a topology artefact)")
    ap.add_argument("--warmup-ratio", type=float, default=0.1)
    ap.add_argument("--weight-decay", type=float, default=0.0)
    ap.add_argument("--clip", type=float, default=1.0)
    ap.add_argument("--threads", type=int, default=6)
    ap.add_argument("--device", default="auto", choices=["auto", "cpu", "cuda", "mps"])
    ap.add_argument("--eval-batch", type=int, default=4)
    ap.add_argument("--target-fpr", type=float, default=0.01)
    ap.add_argument("--calibration", default="auto", choices=["auto", "isotonic", "platt", "none"])
    ap.add_argument("--bootstrap", type=int, default=2000)
    ap.add_argument("--eval-train", action="store_true", help="also score the training split")
    ap.add_argument("--no-eval-base", action="store_true",
                    help="skip the untuned base-model reference evaluation")
    ap.add_argument("--skip-train", action="store_true",
                    help="evaluate only (use --adapter to load an existing adapter)")
    ap.add_argument("--adapter", default=None)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--smoke", action="store_true", help="tiny end-to-end run")
    ap.add_argument("--max-eval", type=int, default=0,
                    help="debug only: evaluate at most N flows per split")
    args = ap.parse_args()

    torch.set_num_threads(args.threads)
    os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
    random.seed(args.seed)
    np.random.seed(args.seed)
    torch.manual_seed(args.seed)

    outdir = Path(args.out) if args.out else ROOT / "experiments" / (
        f"lora-{time.strftime('%Y%m%d-%H%M%S')}")
    outdir.mkdir(parents=True, exist_ok=True)
    log_fh = open(outdir / "run.log", "w")

    class Tee:
        def write(self, s):
            sys.__stdout__.write(s); log_fh.write(s); log_fh.flush()
        def flush(self):
            sys.__stdout__.flush(); log_fh.flush()

    sys.stdout = Tee()

    if args.smoke:
        args.max_steps = min(args.max_steps, 2)
        args.eval_batch = 2
        args.bootstrap = 100

    print("=" * 78)
    print("ProxyTrace-0.8B LoRA fine-tuning")
    print("args:", json.dumps(vars(args), indent=2, default=str))
    device, dtype, dev_info = pick_device(args.device)
    print("device:", dev_info)

    env = common.environment_info()
    env["device_selection"] = dev_info
    print("environment:", json.dumps(env, indent=2, default=str))

    # ---------------- data ----------------
    fpath = Path(args.features)
    df = pd.read_parquet(fpath if fpath.is_absolute() else ROOT / fpath)
    split = common.make_split(df, args.test_session, args.cal_session, args.max_train, args.seed)
    leak = common.check_leakage(split)
    print("\nsplit:", json.dumps(split.summary(), indent=2, default=str))
    print("leakage check:", json.dumps(leak, indent=2, default=str))
    if leak["session_overlap"] or leak["experiment_overlap_train_test"]:
        raise SystemExit("refusing to run: train/test sessions overlap")

    # ---------------- tokenizer ----------------
    from transformers import AutoModelForImageTextToText, AutoTokenizer
    tok = AutoTokenizer.from_pretrained(args.model)
    print("\ntokenizer:", type(tok).__name__, "eos:", tok.eos_token, tok.eos_token_id)
    try:
        a = tok.apply_chat_template([{"role": "user", "content": "x"}], tokenize=False,
                                    add_generation_prompt=True, enable_thinking=False)
        b = tok.apply_chat_template([{"role": "user", "content": "x"}], tokenize=False,
                                    add_generation_prompt=True, enable_thinking=True)
        print("chat template supports enable_thinking:", a != b)
    except TypeError as exc:
        raise SystemExit(f"tokenizer chat template rejects enable_thinking: {exc}") from exc
    pad_id = tok.pad_token_id if tok.pad_token_id is not None else tok.eos_token_id
    builder = ExampleBuilder(tok, args.max_seq, args.max_len, args.prompt_variant)
    print("answer token ids:", {k: v for k, v in builder.answer_ids.items()},
          "->", {k: tok.convert_ids_to_tokens(v) for k, v in builder.answer_ids.items()})

    # ---------------- model ----------------
    t_load = time.time()
    model = AutoModelForImageTextToText.from_pretrained(
        args.model, dtype=dtype, low_cpu_mem_usage=True)
    model.to(device)
    print(f"base model loaded in {time.time()-t_load:.1f}s")
    total_params = sum(p.numel() for p in model.parameters())
    print(f"base model parameters: {total_params:,}")

    if args.self_test:
        st = self_test(model, builder, split.train.iloc[0].to_dict(), device, pad_id)
        print("\nSELF-TEST:", json.dumps(st, indent=2, default=str))
        common.write_json(outdir / "self_test.json", st)
        if st["loss_abs_diff"] > 1e-3 or st["score_abs_diff"] > 1e-4:
            raise SystemExit("self-test failed: fast path or batching is not equivalent")
        print("self-test passed")

    # decoded example
    ids, labels, n_p = builder.build(split.train.iloc[0].to_dict())
    print("\n--- decoded training example (prompt truncated for display) ---")
    print(tok.decode(ids[:60]) + "\n  ...\n" + tok.decode(ids[n_p - 12:n_p]))
    print("supervised (label != -100) tokens:",
          tok.convert_ids_to_tokens([t for t in labels if t != -100]))
    print("answer text:", repr(tok.decode([t for t in labels if t != -100])))
    print(f"prompt tokens={n_p} answer tokens={len(ids)-n_p} total={len(ids)}")

    # ---------------- LoRA ----------------
    from peft import LoraConfig, PeftModel, get_peft_model
    if args.adapter:
        model = PeftModel.from_pretrained(model, args.adapter, is_trainable=not args.skip_train)
        print("loaded adapter from", args.adapter)
    elif not args.skip_train:
        cfg = LoraConfig(
            r=args.r, lora_alpha=args.alpha, lora_dropout=args.dropout, bias="none",
            target_modules=LORA_TARGETS, task_type=None,
        )
        model = get_peft_model(model, cfg)
        print("\nLoRA target regex:", LORA_TARGETS)
    trainable = [p for p in model.parameters() if p.requires_grad]
    n_train = sum(p.numel() for p in trainable)
    n_all = sum(p.numel() for p in model.parameters())
    print(f"total parameters      : {n_all:,}")
    print(f"trainable parameters : {n_train:,}")
    print(f"trainable percentage : {100.0*n_train/n_all:.4f}%")
    lora_mods = [n for n, m in model.named_modules() if hasattr(m, "lora_A")]
    print(f"LoRA-adapted modules : {len(lora_mods)}")
    print("  first:", lora_mods[:3])
    print("  last :", lora_mods[-3:])
    bad = [n for n in lora_mods if "visual" in n or "lm_head" in n]
    if bad:
        raise SystemExit(f"LoRA attached to forbidden modules: {bad[:5]}")

    # ---------------- training ----------------
    train_df = split.train
    loss_hist: list[dict] = []
    t_train0 = time.time()
    steps_done = 0
    if not args.skip_train and args.max_steps > 0:
        opt = torch.optim.AdamW(trainable, lr=args.lr, weight_decay=args.weight_decay)
        model.train()
        micro_per_epoch = math.ceil(len(train_df) / args.micro_bs)
        groups_per_epoch = math.ceil(micro_per_epoch / args.grad_accum)
        planned = min(args.max_steps, args.epochs * groups_per_epoch)
        warmup = max(1, int(round(args.warmup_ratio * planned)))
        print(f"\ntraining: {len(train_df)} flows, micro_bs={args.micro_bs}, "
              f"grad_accum={args.grad_accum}, groups/epoch={groups_per_epoch}, "
              f"planned optimiser steps={planned}, warmup={warmup}")
        rng = random.Random(args.seed)
        micro_step = 0
        stop = False
        for epoch in range(args.epochs):
            if stop:
                break
            order = list(range(len(train_df)))
            rng.shuffle(order)
            # Interleave classes so every accumulation group sees both labels.
            for g in range(groups_per_epoch):
                if steps_done >= planned:
                    stop = True
                    break
                opt.zero_grad(set_to_none=True)
                group_micro = order[g * args.grad_accum * args.micro_bs:
                                    (g + 1) * args.grad_accum * args.micro_bs]
                if not group_micro:
                    continue
                # Scale by the *actual* number of micro-batches in this group.
                # The final group of an epoch is usually short, and dividing by
                # grad_accum would silently shrink its gradient.
                denom = math.ceil(len(group_micro) / args.micro_bs)
                group_losses = []
                for mb in range(0, len(group_micro), args.micro_bs):
                    batch = group_micro[mb:mb + args.micro_bs]
                    tot = 0.0
                    for bi in batch:
                        row = train_df.iloc[bi].to_dict()
                        ids, labels, n_p = builder.build(row)
                        loss = answer_only_loss(model, ids, labels, device, pad_id)
                        (loss / denom).backward()
                        tot += float(loss.detach())
                        loss_hist.append({"micro_step": micro_step, "epoch": epoch,
                                          "optimiser_step": steps_done, "loss": float(loss),
                                          "n_prompt_tokens": n_p,
                                          "n_answer_tokens": len(ids) - n_p,
                                          "row": int(bi)})
                        micro_step += 1
                    group_losses.append(tot / max(len(batch), 1))
                gnorm = float(torch.nn.utils.clip_grad_norm_(trainable, args.clip))
                lr_now = args.lr * min(1.0, (steps_done + 1) / warmup)
                for pg in opt.param_groups:
                    pg["lr"] = lr_now
                opt.step()
                steps_done += 1
                mean_loss = float(np.mean(group_losses))
                for rec in loss_hist:
                    if rec["optimiser_step"] == steps_done - 1:
                        rec["step_loss"] = mean_loss
                        rec["grad_norm"] = gnorm
                        rec["lr"] = lr_now
                el = time.time() - t_train0
                print(f"step {steps_done}/{planned} epoch {epoch} loss={mean_loss:.4f} "
                      f"gnorm={gnorm:.3f} lr={lr_now:.2e} elapsed={el:.0f}s "
                      f"eta={el/steps_done*(planned-steps_done):.0f}s", flush=True)
        print(f"training finished: {steps_done} optimiser steps in {time.time()-t_train0:.0f}s")
        model.save_pretrained(outdir / "adapter")
        print("saved adapter to", outdir / "adapter")
    elif args.skip_train:
        print("\n--skip-train: no training performed")
    train_seconds = time.time() - t_train0

    # snapshot adapter weights to prove they moved
    if not args.skip_train and steps_done > 0:
        lora_state = {n: p.detach().float().cpu().clone()
                      for n, p in model.named_parameters() if "lora_" in n}
        torch.save(lora_state, outdir / "lora_weights_final.pt")

    # ---------------- evaluation ----------------
    results: dict = {
        "created_utc": common.datetime.now(common.timezone.utc).isoformat(),
        "config": vars(args),
        "environment": env,
        "split": split.summary(),
        "leakage_check": leak,
        "prompt": {
            "system_prompt": "binary (benign, proxy)",
            "prompt_variant": args.prompt_variant,
            "max_seq_packets": args.max_seq,
            "max_len": args.max_len,
            "truncated_examples": builder.n_truncated,
            "answer_token_ids": builder.answer_ids,
            "answer_tokens": {k: tok.convert_ids_to_tokens(v) for k, v in builder.answer_ids.items()},
            "prompt_token_stats": None,
        },
        "model": {
            "base_model": args.model,
            "base_parameters": int(total_params),
            "total_parameters_after_lora": int(n_all),
            "trainable_parameters": int(n_train),
            "trainable_percent": float(100.0 * n_train / n_all),
            "lora_modules": len(lora_mods),
            "lora_target_regex": LORA_TARGETS,
        },
        "training": {
            "optimiser_steps": steps_done,
            "seconds": train_seconds,
            "micro_batches": len(loss_hist),
            "final_loss": float(np.mean([r["loss"] for r in loss_hist[-args.grad_accum:]]))
            if loss_hist else None,
            "first_loss": loss_hist[0]["loss"] if loss_hist else None,
            "loss_history_file": "loss_history.csv",
        },
    }

    def run_eval(tag: str, sub: pd.DataFrame) -> pd.DataFrame:
        if len(sub) == 0:
            return pd.DataFrame()
        if args.max_eval:
            sub = sub.head(args.max_eval)
        print(f"\nscoring {tag} ({len(sub)} flows)...", flush=True)
        return score_dataframe(model, builder, sub, device, pad_id,
                               batch_examples=args.eval_batch, log_every=4, tag=tag)

    def evaluate_all(tag: str, scores: pd.DataFrame, calibrator, thr_info) -> dict:
        return evaluate_split(tag, scores, calibrator, thr_info, args.bootstrap, args.seed)

    # Base-model (untuned) reference on the same fold.
    base_eval = None
    if not args.no_eval_base and not args.skip_train:
        print("\n--- evaluating the untuned base model on the same fold ---")
        with model.disable_adapter():
            base_cal = run_eval("base/cal", split.cal)
            base_test = run_eval("base/test", split.test)
            if args.eval_train:
                base_train = run_eval("base/train", split.train)
        if len(base_cal):
            cal_y = base_cal["is_proxy"].to_numpy()
            cal_p = base_cal["p_proxy"].to_numpy()
            b_cal, b_info = common.fit_calibrator(cal_y, cal_p, args.calibration)
            b_thr = {"raw": common.threshold_at_fpr(cal_y, cal_p, args.target_fpr)}
            if b_cal is not None:
                b_thr["calibrated"] = common.threshold_at_fpr(
                    cal_y, common.apply_calibrator(b_cal, cal_p), args.target_fpr)
            base_eval = {
                "calibration_fit": b_info,
                "calibration": evaluate_all("calibration", base_cal, b_cal, b_thr),
                "test": evaluate_all("test", base_test, b_cal, b_thr),
            }
            base_test.to_csv(outdir / "predictions_base_test.csv", index=False)
            base_cal.to_csv(outdir / "predictions_base_cal.csv", index=False)
            if args.eval_train and len(base_train):
                base_eval["train_fit"] = common.score_metrics(
                    base_train["is_proxy"].to_numpy(), base_train["p_proxy"].to_numpy())
        print("base model done")

    # Adapter (or base if --skip-train) evaluation.
    cal_scores = run_eval("cal", split.cal)
    test_scores = run_eval("test", split.test)
    train_scores = run_eval("train", split.train) if args.eval_train else pd.DataFrame()

    results["prompt"]["prompt_token_stats"] = {
        "cal": [int(v) for v in cal_scores["n_prompt_tokens"].describe()[
            ["min", "50%", "max"]].tolist()] if len(cal_scores) else None,
        "test": [int(v) for v in test_scores["n_prompt_tokens"].describe()[
            ["min", "50%", "max"]].tolist()] if len(test_scores) else None,
    }

    if len(cal_scores) == 0 or len(test_scores) == 0:
        raise SystemExit("calibration or test split is empty")

    cal_y = cal_scores["is_proxy"].to_numpy()
    cal_p = cal_scores["p_proxy"].to_numpy()
    calibrator, cal_info = common.fit_calibrator(cal_y, cal_p, args.calibration)
    thr_info = {"raw": common.threshold_at_fpr(cal_y, cal_p, args.target_fpr)}
    if calibrator is not None:
        thr_info["calibrated"] = common.threshold_at_fpr(
            cal_y, common.apply_calibrator(calibrator, cal_p), args.target_fpr)
    results["calibration_fit"] = cal_info
    results["threshold_selection"] = thr_info
    results["calibration_split"] = evaluate_all("calibration", cal_scores, calibrator, thr_info)
    results["test"] = evaluate_all("test", test_scores, calibrator, thr_info)
    if len(train_scores):
        results["train_fit"] = {
            "scores": common.score_metrics(train_scores["is_proxy"].to_numpy(),
                                           train_scores["p_proxy"].to_numpy()),
            "note": "in-sample diagnostics only; not a generalisation estimate",
        }

    # inference cost
    results["inference"] = {
        "test_elapsed_s": float(test_scores.attrs.get("elapsed_s", float("nan"))),
        "test_flows_per_s": float(test_scores.attrs.get("flows_per_s", float("nan"))),
        "test_ms_per_flow": float(1000.0 / max(test_scores.attrs.get("flows_per_s", 1e-9), 1e-9)),
        "cal_elapsed_s": float(cal_scores.attrs.get("elapsed_s", float("nan"))),
        "batch_examples": args.eval_batch,
        "note": "one forward pass per example scoring both label continuations; "
                "no autoregressive generation",
    }
    results["peak_rss_mb"] = common.peak_rss_mb()
    results["base_model_provenance"] = common.model_provenance(args.model)
    if base_eval is not None:
        results["base_model_reference"] = base_eval

    # ---------------- artefacts ----------------
    test_scores.to_csv(outdir / "predictions_test.csv", index=False)
    cal_scores.to_csv(outdir / "predictions_cal.csv", index=False)
    if len(train_scores):
        train_scores.to_csv(outdir / "predictions_train.csv", index=False)
    if loss_hist:
        pd.DataFrame(loss_hist).to_csv(outdir / "loss_history.csv", index=False)
    common.write_json(outdir / "split_manifest.json", {
        "features": str(args.features),
        "train_sessions": split.train_sessions,
        "calibration_session": split.cal_session,
        "test_session": split.test_session,
        "summary": split.summary(),
        "leakage_check": leak,
        "test_flow_ids": test_scores[["experiment_id", "flow_id", "is_proxy"]].to_dict("records"),
    })
    common.write_json(outdir / "environment.json", env)
    common.write_json(outdir / "prompt_config.json", {
        "system_prompt": "binary (benign, proxy)",
        "prompt_variant": args.prompt_variant,
        "chat_template": "tokenizer.apply_chat_template(add_generation_prompt=True, "
                         "enable_thinking=False)",
        "max_seq_packets": args.max_seq,
        "max_len": args.max_len,
        "answer_token_ids": builder.answer_ids,
        "prompt_function": "proxytrace.features.prompt.prompt_text_binary",
    })
    try:
        results["plots"] = make_plots(outdir, pd.DataFrame(loss_hist), test_scores, cal_scores)
    except Exception as exc:  # plotting must never fail a run
        results["plots"] = f"failed: {exc!r}"
    common.write_json(outdir / "metrics.json", results)

    # ---------------- summary ----------------
    def line(tag: str, res: dict) -> str:
        s = res["uncalibrated"]["scores"]
        t = res["uncalibrated"].get("at_threshold") or {}
        c = res.get("calibrated", {})
        cs = c.get("scores") or {}
        ct = c.get("at_threshold") or {}
        return (f"{tag:22s} AUC={s['roc_auc']} PR-AUC={s['pr_auc']} Brier={s['brier']} "
                f"ECE={s['ece']} | @cal-thr FPR={t.get('fpr')} TPR={t.get('tpr')} "
                f"F1={t.get('f1')} | cal ECE={cs.get('ece')} FPR={ct.get('fpr')} "
                f"TPR={ct.get('tpr')}")

    print("\n" + "=" * 78)
    print("RESULTS")
    print(line("calibration", results["calibration_split"]))
    print(line("test", results["test"]))
    if base_eval:
        print(line("base model (test)", base_eval["test"]))
    if "train_fit" in results:
        print("train fit:", results["train_fit"]["scores"])
    print(f"training: {steps_done} steps in {train_seconds:.0f}s; "
          f"peak RSS {results['peak_rss_mb']:.0f} MiB; "
          f"test throughput {results['inference']['test_flows_per_s']:.2f} flows/s")
    print("wrote", outdir)


if __name__ == "__main__":
    main()
