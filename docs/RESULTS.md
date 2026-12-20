# Results

**Status:** preliminary. Three independent session folds have been trained and
evaluated. The pilot dataset is small (138 flows, 10 sessions) and every
held-out test session contains 8–11 flows, so the numbers below are
*observations about this laboratory*, not deployment performance.

All numbers in this file were produced by the commands in
[Reproduction](#11-reproduction) and are stored as JSON/CSV under `experiments/`.
Nothing here is projected or estimated.

---

## 1. Experimental setup

| Item | Value |
|---|---|
| Base model | `Qwen/Qwen3.5-0.8B` (local copy `models/Qwen3.5-0.8B`), `Qwen3_5ForConditionalGeneration` |
| Adapter | LoRA r=8, α=16, dropout 0.05, bias none |
| LoRA targets | `model.language_model.layers.{0..23}` — `self_attn.{q,k,v,o}_proj`, `linear_attn.{in_proj_qkv,in_proj_z,in_proj_b,in_proj_a,out_proj}`, `mlp.{gate,up,down}_proj`. The vision tower and the tied `lm_head` are excluded. |
| Trainable parameters | 5,411,328 of 858,397,248 (0.6304 %) across 186 adapted modules |
| Optimiser | AdamW, lr 1e-4, weight decay 0, grad clip 1.0, 10 % linear warmup |
| Schedule | 80 optimiser steps, micro-batch 1, gradient accumulation 4, seed 0 |
| Hardware | Intel i5-9500T, 6 threads, no GPU, float32, 15 GiB RAM |
| Prompt | binary chat prompt, `add_generation_prompt=True`, `enable_thinking=False`, 24-packet sequence, `--prompt-variant no_timing` |
| Scoring | complete label-sequence log-likelihood for `proxy`+EOS and `benign`+EOS, normalised over the two |
| Calibration | isotonic (or Platt when a class has <20 calibration samples), fitted on the calibration session only |
| Threshold | smallest score whose empirical FPR on the calibration session is ≤ 1 %, applied unchanged to the test session |

`benign` tokenises to `['ben','ign']` and `proxy` to a single token, so
first-token scoring is invalid and full-sequence scoring is used.

### Folds

| Fold | Test session | Calibration session | Train flows | Test flows |
|---|---|---|---|---|
| 1 | `20261206-matched-chrome` | `20261206-chrome-lan` | 81 (43+/38−) | 11 (6+/5−) |
| 2 | `20261206-matched-download` | `20261206-chrome-lan` | 84 (46+/38−) | 8 (3+/5−) |
| 3 | `20261206-chrome-wan10` | `20261206-chrome-lan` | 82 (43+/39−) | 10 (6+/4−) |

Each fold starts from the unmodified base model and trains its own adapter. No
adapter is ever evaluated on a session that was in its training data. The
leakage check reports zero session overlap, zero experiment overlap and zero
exact flow duplicates between train and test in all three folds.

---

## 2. Headline results

Held-out test session, adapter versus the untuned base model on the identical
fold and identical prompt.

| Fold | Adapter ROC-AUC | Base ROC-AUC | Adapter PR-AUC | Base PR-AUC | Adapter FPR @ cal-thr | Adapter TPR @ cal-thr |
|---|---|---|---|---|---|---|
| 1 matched-chrome | 1.000 | 0.900 | 1.000 | 0.915 | 0.000 | 1.000 |
| 2 matched-download | 1.000 | 0.600 | 1.000 | 0.500 | 0.000 | 1.000 |
| 3 chrome-wan10 | 1.000 | 0.875 | 1.000 | 0.944 | 0.000 | 1.000 |

Confusion matrices at the calibration-derived threshold:

| Fold | TN | FP | FN | TP |
|---|---|---|---|---|
| 1 | 5 | 0 | 0 | 6 |
| 2 | 5 | 0 | 0 | 3 |
| 3 | 4 | 0 | 0 | 6 |

On the calibration session (`chrome-lan`, 46 flows, never used for training) the
untuned base model reaches ROC-AUC **0.615** — indistinguishable from chance —
while the adapter reaches 1.000. Fine-tuning therefore does teach the task; the
base model does not already know it.

### Training

| Fold | Steps | Wall clock | First loss | Final loss | Peak RSS | Test throughput |
|---|---|---|---|---|---|---|
| 1 | 80 | 1572 s | 0.618 | 0.00003 | 9697 MiB | 0.29 flows/s |
| 2 | 80 | 1396 s | 0.173 | 0.00004 | 9375 MiB | 0.32 flows/s |
| 3 | 80 | 1386 s | 0.544 | 0.00010 | 9417 MiB | 0.31 flows/s |

Loss falls from ~0.5 to ~1e-4 in every fold, with a sharp transition around
optimiser steps 40–50. The model fits the training set essentially perfectly;
the question is what it learned.

---

## 3. Conventional baselines on the identical folds

Shape features only (no TLS metadata) and no RTT/inter-arrival features, so the
baselines are denied the same topology artefact the prompt is denied.

| Model | Fold 1 AUC | Fold 2 AUC | Fold 3 AUC | ms/flow (fold 1) |
|---|---|---|---|---|
| Logistic regression | 1.000 | 1.000 | 1.000 | 1.1 |
| Random forest | 1.000 | 1.000 | 1.000 | 42.0 |
| HistGradientBoosting | 1.000 | 0.800 | 1.000 | 1.7 |
| MLP (64,32) | 1.000 | 0.933 | 1.000 | 1.1 |
| XGBoost | 1.000 | 1.000 | 1.000 | 1.1 |
| LightGBM | 1.000 | 1.000 | 1.000 | 1.1 |
| Decision stump (depth 1) | 1.000 | 1.000 | 1.000 | 0.9 |
| Tree (depth 3) | 1.000 | 1.000 | 1.000 | 0.9 |
| **Qwen3.5-0.8B + LoRA** | **1.000** | **1.000** | **1.000** | **3 200** |
| Qwen3.5-0.8B (untuned) | 0.900 | 0.600 | 0.875 | 3 200 |

**The language model provides no measurable accuracy advantage over the
conventional classifiers on this dataset.** Every model, including a depth-1
decision stump, saturates the test sessions. The only clear difference is cost:
the adapter is roughly 2 000–3 000× slower per flow than the fast tabular
models. (Baseline latency was measured on an idle machine; an earlier
measurement taken while a LoRA run occupied all six cores was 10–100× higher and
has been discarded.)

---

## 4. Why every model saturates — confounds and ablation

### 4.1 The test sessions are too small for the metric to mean anything

`training/chance_level.py` counts how many individual features separate each
session perfectly, against the number expected under random labels.

| Session | n (+/−) | Perfectly separating features | Expected by chance | Best feature | Permutation p |
|---|---|---|---|---|---|
| chrome-lan | 46 (20/26) | 0 / 315 | 0.0 | `size_up_max` (0.931) | 0.0000 |
| matched-chrome | 11 (6/5) | 125 / 289 | 1.3 | `packets` (1.000) | 0.0043 |
| chrome-wan10 | 10 (6/4) | 68 / 302 | 2.9 | `payload_up` (1.000) | 0.0095 |
| matched-download | 8 (3/5) | 59 / 285 | 10.2 | `size_down_max` (0.000) | 0.0357 |
| matched-firefox | 9 (5/4) | 141 / 281 | 4.5 | `packets` (1.000) | 0.0159 |

The signal is real — far more features separate the classes than chance would
predict — but a 10-flow test set cannot distinguish a strong model from a
lucky one. **The bootstrap CIs reported in `metrics.json` are degenerate
(1.000–1.000) because every cluster resample is also perfectly separated; they
indicate an absence of counter-evidence, not precision.**

### 4.2 The `matched-*` sessions are not client-matched

In `matched-chrome` the benign flows come from a Go uTLS client and one `curl`
request, while all proxy flows come from `curl` through SOCKS. `bytes_up` alone
separates the session perfectly (2 533–2 904 benign vs 6 771–25 452 proxy).
Fold 1 therefore measures client identification. Fold 3 (`chrome-wan10`) uses
`curl` on both sides and is the cleanest of the three.

### 4.3 SYN RTT is a topology artefact

Median `tcp_syn_rtt_ms` is 0.63 ms for proxied flows (the proxy server is on the
same LAN) and 20–300 ms for direct flows. It is excluded from the prompt
(`--prompt-variant no_timing`) and from the baseline features (`--drop-rtt`).
See `docs/FINDINGS.md` L004.

### 4.4 Ablation: does restoring the timing fields help?

Fold 3 was retrained from scratch with `--prompt-variant full`, which restores
SYN RTT, inter-arrival statistics, the 1 000 ms window count and the per-packet
inter-arrival times.

| Variant | Test ROC-AUC | Base test ROC-AUC | Cal-session Brier | Cal-session ECE | Cal-session TLS-benign flag rate @0.5 | Train time |
|---|---|---|---|---|---|---|
| `no_timing` | 1.000 | 0.875 | 0.089 | 0.098 | 0.000 | 1386 s |
| `full` | 1.000 | 0.333 | 0.149 | 0.155 | 0.136 | 2017 s |

Restoring the timing fields does **not** improve the adapter — it leaves the
test result unchanged and *increases* the false-positive rate on held-out TLS
benign traffic in the calibration session from 0 % to 13.6 %. The non-TLS
shortcut is unchanged (mean P(proxy) 0.999, 100 % flagged). The timing artefact
is therefore not what the adapter is relying on; the prompt is also 48 % longer,
which costs 46 % more training time. `no_timing` is kept as the default.

---

## 5. What the adapter actually learned

### 5.1 A shortcut that flags all non-TLS traffic — in two of three folds

No training split contains a single benign flow without a TLS ClientHello: all
SSH and QUIC traffic lives in `chrome-lan`, which is the calibration session in
every fold. The model therefore never sees non-TLS benign traffic during
training. Held-out result on those four flows:

| Run | Mean P(proxy) on held-out SSH+QUIC | Flag rate @0.5 | @0.9 | @0.99 | Mean P(proxy) on held-out TLS benign |
|---|---|---|---|---|---|
| fold 1 matched-chrome | 0.877 | 1.00 | 0.50 | 0.50 | 0.046 |
| fold 1 (corrected accumulation) | 0.970 | 1.00 | 1.00 | 0.50 | 0.044 |
| fold 2 matched-download | 0.00002 | 0.00 | 0.00 | 0.00 | 0.000 |
| fold 3 chrome-wan10 | 0.996 | 1.00 | 1.00 | 1.00 | 0.0006 |
| fold 3 + timing fields | 0.999 | 1.00 | 1.00 | 1.00 | 0.142 |

In four of the five adapters the model has learned *absence of a TLS
ClientHello ⇒ proxy* and flags every SSH and QUIC flow. Fold 2, trained with
identical hyperparameters and seed on a slightly different training set, does
not. **The learned rule is therefore not stable across folds, and in most runs
it would generate false positives on any non-TLS traffic in a real network.**

### 5.2 The scores are saturated, so the threshold is degenerate

| Fold | Fraction p<0.01 | Fraction p>0.99 | Median abs log-likelihood margin | Calibration-derived threshold |
|---|---|---|---|---|
| 1 | 0.45 | 0.55 | 21.9 nats | 0.99999985 |
| 2 | 0.63 | 0.38 | 17.4 nats | 0.00004 |
| 3 | 0.30 | 0.60 | 15.1 nats | 0.99999 |

The output distribution is bimodal at ~0 and ~1. Because the calibration
negatives are all at one extreme, the FPR-1 % threshold lands at an arbitrary
extreme of the other (0.99999 in fold 3, 4e-5 in fold 2). The reported
"achieved test FPR = 0.000" is a consequence of that saturation, not of a
well-behaved operating point. **These probabilities must not be interpreted as
probabilities**, and isotonic calibration cannot repair a score distribution
with no intermediate values.

In fold 3 the calibration threshold is set by a QUIC flow that the model scores
at 0.99999 — the threshold is literally the score of a false positive.

### 5.3 The untuned base model has a strong label-length prior

The base model assigns P(proxy) ≈ 0.77–0.84 to *every* flow. Length-normalised
scoring (mean per-token log-likelihood, which removes the 2-token vs 3-token
asymmetry) leaves ROC-AUC unchanged (0.615 vs 0.615 on the calibration
session), so this is a constant offset that does not affect ranking. It does
mean the raw base-model probabilities are meaningless without calibration.

---

## 6. Reproducibility checks

* **Adapter reload.** The fold-3 adapter was reloaded into a fresh process with
  `--skip-train --adapter` and re-scored. All 10 test scores and all 46
  calibration scores are bit-identical to the original run
  (`experiments/reload-check-fold3/`).
* **Gradient-accumulation fix.** An earlier version scaled the final, short
  accumulation group of each epoch by `grad_accum` instead of its actual size.
  Fold 1 was retrained after the fix: test ROC-AUC 1.000, FPR 0.000, TPR 1.000
  and base ROC-AUC 0.900 are unchanged, so the defect did not affect the
  conclusions (`experiments/lora-fold1-matched-chrome-fixed/`).
* **Loss path.** `--self-test` verifies that the `logits_to_keep` fast path
  matches the full-logits path to 5.4e-7 and that batched scoring matches
  single-example scoring to 2.9e-6.
* **Base model identity.** Revision
  `2fc06364715b967f1860aea9cf38778875588b17`, recorded in
  `model_provenance.json` in every run directory.

## 7. Conclusions supported by the evidence

1. **The LoRA pipeline works.** Loss falls from ~0.5 to ~1e-4, adapter weights
   update, the adapter saves, reloads and reproduces identical scores. 80
   optimiser steps take ~24 minutes on 6 CPU threads.
2. **Fine-tuning teaches the task.** Base model ROC-AUC on the calibration
   session is 0.615 (chance); the adapter is 1.000.
3. **The language model gives no measurable benefit over conventional
   classifiers here.** A depth-1 decision stump matches it on all three folds at
   ~2 000–3 000× lower latency.
4. **The adapter learns a shortcut in four of five runs** and flags all
   non-TLS benign traffic. This is a genuine generalisation failure, not a
   metric artefact.
5. **The evaluation cannot currently support strong claims.** Test sessions have
   8–11 flows, the `matched-*` sessions are client-confounded, and the
   adapter's probabilities are saturated.

## 8. Known limitations

* 138 flows in 10 sessions; no fold has more than 11 test flows.
* All proxy traffic comes from one implementation (Xray REALITY + Vision) on one
  LAN. There is no VPN class and no second proxy implementation.
* No non-TLS benign traffic in any training split (see 5.1).
* The proxy server is on the same LAN as the client; only `netem` provides
  path-latency variation and it does not equalise the two paths.
* Single seed per fold; no variance estimate across seeds.
* Test-session ECE is not computed (fewer than 20 samples); Brier score is
  reported but is dominated by saturation.

## 9. Recommended next experiments

1. **Collect more data.** Nothing else fixes the sample-size problem. Target
   ≥100 flows per held-out session and ≥5 sessions per class.
2. **Put non-TLS benign traffic in the training splits.** Add SSH/QUIC/DNS
   captures to several sessions, or stop using `chrome-lan` as the calibration
   session in every fold.
3. **Client-match the `matched-*` sessions.** Generate the benign side with the
   same `curl` client used for the proxy side.
4. **Run leave-one-session-out across all 10 sessions** and pool the 138
   held-out predictions. This is the only design that gives a test set large
   enough to be informative; it costs ~10 training runs (~4 h on this host).
5. **Repeat each fold with ≥3 seeds** to measure the stability of the shortcut
   behaviour seen in 5.1.
6. **Regularise the output.** Label smoothing or a shorter schedule may prevent
   the saturation that makes the threshold meaningless.
7. **Capture a second proxy implementation and a VPN class** before making any
   claim about proxy detection in general.

---

## 10. Operational consequences (base rate, FPPM, abstention)

Produced by `training/operational_analysis.py` from the committed per-flow
predictions (`experiments/operational-*/report.json`). The FPR the test folds
show is zero, but zero false positives out of 4-5 negatives is not a
measurement: the smallest non-zero FPR the 26-negative calibration session can
resolve is **1/26 = 3.85 %, i.e. 38 462 false positives per million flows**.
Planning with that floor rather than the observed zero:

| Prevalence of proxies | Precision at 3.85 % FPR, TPR 1.0 |
|---|---|
| 1 in 1 000 000 | 0.003 % |
| 1 in 100 000 | 0.026 % |
| 1 in 10 000 | 0.26 % |
| 1 in 1 000 | 2.5 % |
| 1 in 100 | 21 % |

Even at a generous 1 % proxy prevalence, four of five alerts would be false.
This is the standard base-rate collapse, and it is the strongest argument for
host-level aggregation and endpoint evidence over per-flow scores.

The risk-coverage curve is flat at accuracy 1.0 for every run: with saturated
bimodal scores there is no confidence region to abstain on, so abstention
cannot be evaluated usefully until the scores are regularised. The failure
taxonomy at the calibration threshold is empty on the test flows for the same
reason. A session-level aggregation stand-in flags at least one flow in every
test session, which shows only that the grouping available in the committed
predictions is too coarse to simulate a host honestly.

## 11. Reproduction

```bash
# LoRA fold (test = matched-chrome, calibration = chrome-lan)
.venv/bin/python training/train_qwen_lora.py \
    --test-session matched-chrome --cal-session chrome-lan \
    --epochs 4 --max-steps 80 --lr 1e-4 --r 8 --seed 0 \
    --prompt-variant no_timing --eval-train --eval-batch 4 \
    --out experiments/lora-fold1-matched-chrome

# Conventional baselines on the identical fold
.venv/bin/python training/baseline_fold.py \
    --test-session matched-chrome --cal-session chrome-lan \
    --feature-group shape --drop-rtt \
    --out experiments/baseline-fold1-shape-nortt

# Chance level, error analysis, consolidated report
.venv/bin/python training/chance_level.py --feature-group shape --drop-rtt
.venv/bin/python training/error_analysis.py --run experiments/lora-fold1-matched-chrome
.venv/bin/python training/analyze_runs.py \
    --lora experiments/lora-fold1-matched-chrome \
    --baseline experiments/baseline-fold1-shape-nortt
```

`training/run_folds.sh` and `training/run_folds2.sh` reproduce the full
sequence used here. Adapter weights are written to
`experiments/<run>/adapter/` and are excluded from Git by `.gitignore`; the
adapter configuration, metrics, loss history, split manifest, environment record
and per-sample predictions are committed.

## 12. Addendum: fresh WAN session (2026-12-20)

The original pilot captures and feature table were not preserved locally and
the two laboratory nodes were unreachable (pc1 offline, pc2 refusing SSH), so
the pilot could not be re-run or rebuilt. With root access to the project's
public REALITY server (braydos.com), a small new session was captured on the
server loopback instead: 8 proxy flows through the REALITY client and 16
fallback flows (unauthenticated connections forwarded to the camouflage
target), 24 flows total (`experiments/20261220-vps-wan`, features
`datasets/features/vps-v1`, single-feature report
`reports/vps-feature-report.json`).

This is **exploratory, not a fold**: one session, one vantage, no
session-level holdout, and the two classes come from different client stacks
(xray uTLS vs curl/OpenSSL), so any separating feature may encode the client
rather than the proxy. The best single feature reaches only AUC 0.78
(`early_first10_iat_ms_max`), which is what a genuine WAN capture with
realistic RTT and a shared endpoint looks like: no trivial separator. It does
not update any of the earlier conclusions, and it cannot substitute for the
≥100-flows-per-session dataset recommended in §9.

## 13. Addendum: multi-session VPS pilot (2026-12-20)

After the pilot captures were lost, four sessions were captured on the project's
REALITY server (loopback vantage) with `netem` on `lo` and different uTLS
presets: `s1-lan` (chrome, no delay), `s2-wan10` (firefox, 10 ms),
`s3-wan30` (safari, 30 ms), `s4-lossy` (chrome, 10 ms + 1 % loss). Each session
has one proxy capture and one fallback capture, 24 flows each; with the earlier
WAN session the table `datasets/features/vps-v2` has 120 flows in 5 sessions
(proxy 56, benign 64).

Held-out runs, `baseline_fold.py --drop-rtt --feature-group shape`, test
session never in train:

| Run | Test | Cal | Train sessions | Best AUC | Stump AUC |
|---|---|---|---|---|---|
| `vps2-cross-fp-safari` | s3-wan30 | s1-lan | s2, s4, vps-wan | 1.000 | 0.500 |
| `vps2-cross-fp-firefox` | s2-wan10 | s1-lan | s3, s4, vps-wan | 1.000 | 1.000 |
| `vps2-early-window` (`--feature-group early`) | s3-wan30 | s1-lan | s2, s4, vps-wan | 1.000 | 0.500 |

Every test session still has only 12 flows per class and the classes still come
from different client stacks (xray uTLS for proxy, curl/OpenSSL for fallback),
so these numbers repeat the pilot's caveat: separable, but not attributable to
proxy behaviour alone. The early-window run uses only the first-10/20/50-packet
and first-250/1000/3000-ms aggregates (270 features) and reaches the same
saturation, so the decision does not need the whole flow.

What is genuinely new: the dataset now has four netem/fingerprint sessions on
one endpoint, which makes session-level holdouts repeatable without the
original LAN lab.

### 13.1 Cross-workload holdout (`vps2-cross-workload`)

A fifth session, `s5-download`, changes the workload: the proxy side downloads
1-2 MiB files while the benign side fetches HTML through the fallback, with the
same 10 ms netem and chrome preset. The table now has 140 flows (64 proxy,
76 benign). Trained on the other sessions and calibrated on `s1-lan`, the
full-featured models still reach ROC-AUC 1.000, but unlike every earlier
holdout:

| Model | ROC-AUC | FPR @ cal threshold |
|---|---|---|
| Logistic regression | 1.000 | 0.167 |
| HistGradientBoosting | 1.000 | 0.000 |
| LightGBM | 1.000 | 0.417 |
| MLP | 1.000 | 0.750 |
| Decision stump (depth 1) | 0.917 | 0.167 |
| Tree (depth 3) | 0.917 | 0.167 |

The workload shift costs the weakest models real false positives and drops
the stump below perfect separation. Caveat as before: the download session
also makes the two classes differ in transfer size (1-2 MiB proxy vs small
HTML benign), so part of the separation is workload, not proxy behaviour.
This is the first holdout in the project that does not fully saturate, and it
is the best available evidence that cross-workload evaluation is worth more
data.

### 13.2 Count-raising round and SSH negatives

A further capture on the VPS (`s6-more`: 40 proxy flows, 80 TLS-benign flows,
32 SSH banner connections at 10 ms netem) brings `vps-v2` to **292 flows in
7 sessions: 104 proxy, 156 TLS-benign, 32 SSH**. The P3.4 (≥100 proxy) and
P3.6 (≥150 benign) targets are met; P3.7 has its SSH half only, since no
capture path is available for WebSocket negatives (the fallback target does
not speak WebSocket and the server port is occupied by Xray).

Holdout on the new session (test `s6-more`, calibration `s1-lan`, shape
features, RTT dropped). Every model has TPR 1.000; the false-positive rate at
the calibration threshold is the interesting part:

| Model | FPR | False positives | What they are |
|---|---|---|---|
| LightGBM | 0.554 | 62 | all 32 SSH + 30 TLS |
| MLP | 0.473 | 53 | mixed |
| Logistic regression | 0.286 | 32 | **all 32 SSH** |
| Random forest | 0.286 | 32 | **all 32 SSH** |
| XGBoost | 0.009 | 1 | TLS |
| HistGBDT / stump / depth-3 tree | 0.000 | 0 | — |

This is the §5.1 shortcut measured on real SSH traffic at test time: two model
families classify every non-TLS flow as proxy, while others do not. The
behaviour is model-dependent, not a property of the features alone.

### 13.3 Cross-version holdout (`vps2-cross-version`)

Xray **v26.10.31** was downloaded to the VPS and run as the *client* against the
unchanged **v26.11.9** server, with the same chrome preset and 10 ms netem as
`s1-lan`/`s6-more`. The session (`s7-oldver`) adds 20 proxy and 20 TLS-benign
flows; `vps-v2` is now 332 flows (124 proxy, 208 benign) in 9 sessions.

Held out as the test session with `s1-lan` for calibration:

| Model | ROC-AUC | FPR @ cal threshold |
|---|---|---|
| Logistic regression | 1.000 | 0.000 |
| Random forest | 1.000 | 0.000 |
| HistGradientBoosting | 1.000 | 0.050 |
| MLP | 1.000 | 0.050 |
| XGBoost / LightGBM | 1.000 | 0.000 |
| Decision stump / depth-3 tree | 1.000 | 0.000 |

Within this dataset the older client build does not break the classifier. The
caveat is important: only one older build was tested, the server version was
unchanged, and the class confound (xray uTLS vs curl) is still present; this is
evidence against a catastrophic version dependency, not proof of
version-invariance.

### 13.4 OOD and abstention

Computed from the `s6-more` holdout predictions
(`experiments/vps2-ssh-holdout/ood_abstention.json`) with SSH treated as
out-of-distribution (non-TLS) and TLS-benign as in-distribution:

| Model | OOD AUC (SSH vs TLS-benign) | mean P(proxy) SSH | mean P(proxy) TLS-benign |
|---|---|---|---|
| Logistic regression | 1.000 | 0.065 | 0.001 |
| Random forest | 1.000 | 0.050 | 0.000 |
| HistGradientBoosting | 1.000 | 0.003 | 0.000 |
| MLP | 0.000 | 0.010 | 0.133 |
| XGBoost | 0.636 | 0.001 | 0.001 |
| LightGBM | 0.619 | 0.001 | 0.000 |
| Stump / depth-3 tree | 0.500 | 0.000 | 0.000 |

The OOD behaviour is model-dependent and inverted between families: logistic
regression and the tree ensembles give SSH *higher* proxy scores than TLS
benign, while the MLP does the opposite. Risk-coverage curves (ranked by
`|p-0.5|`) are flat at accuracy 1.0 for every model because the scores are
saturated, so abstention cannot be characterised on this data. These are
recorded as a negative result: `p_proxy` is not a usable OOD score.

### 13.5 WebSocket negatives

A local WebSocket echo server on the VPS (:8080) served 30 upgrade handshakes
captured on loopback; `candidate_flows` now accepts the dedicated port
(443/22/8080 by default, still overridable). `vps-v2` is now **362 flows in
10 sessions: 124 proxy, 176 TLS-benign, 32 SSH, 30 WebSocket**. P3.7's
"≥30 each" is met (32 SSH, 30 WebSocket); the SSH flows are banner reads, not
authenticated sessions, and the WebSocket flows are handshakes followed by a
server close, not sustained duplex traffic.

### 13.6 Host-level aggregation

`training/host_aggregation.py` pools the held-out predictions of the tabular
runs (one run per session fold, 260 flows) and groups them by capture
experiment as a host stand-in (11 hosts: 5 with proxy flows, 6 without).

| Model | Flow AUC | Host AUC (max) | Host AUC (mean) | Host FPR @0.5 (max) |
|---|---|---|---|---|
| Logistic regression | 1.000 | 1.000 | 1.000 | 0.000 |
| Decision stump | 0.931 | 0.800 | 0.850 | 0.333 |

For the strong model, aggregation preserves perfect separation. For the weak
one it makes things worse: taking the maximum over a host's flows turns a
single false-positive flow into a false-positive host (FPR 0.33 vs 0.17 for
the mean). Host aggregation is therefore not a free improvement; it needs a
per-flow score that is already well behaved. Caveat: the hosts are capture
experiments and the pooled runs use different models on different folds.

### 13.7 Fusion of the language model and a tabular detector

The Qwen3.5-0.8B base model was downloaded (`models/Qwen3.5-0.8B`, revision
`2fc0636`) and a LoRA fold trained on `vps-v2` with the same split as
`vps2-cross-fp-safari` (test `s3-wan30`, calibration `s1-lan`). The adapter
reaches test ROC-AUC 1.000; the untuned base model also reaches 1.000 on this
session (unlike the original pilot's calibration session, where it was at
chance), which shows how little this test set discriminates.

`training/fusion_compare.py` joins the two runs on `(experiment_id, flow_id)`
(24 identical flows) and compares:

| Detector | ROC-AUC | PR-AUC | Latency |
|---|---|---|---|
| Logistic regression (tabular) | 1.000 | 1.000 | 0.80 ms/flow |
| LoRA adapter (0.8B) | 1.000 | 1.000 | ~6.4 s/flow (~1 250x slower) |
| Rank fusion | 1.000 | 1.000 | sum of both |
| Probability fusion | 1.000 | 1.000 | sum of both |

Fusion does not beat the best single detector, and the language model costs
three orders of magnitude more. This repeats the pilot's conclusion on the
rebuilt dataset: no measurable benefit from the LLM, no measurable benefit
from fusing it.
