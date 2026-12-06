# Training Plan

## 1. Hardware reality

The project is CPU-only. No CUDA GPU is available on the workstation, pc1 or
pc2. Qwen3.5-0.8B is therefore loaded in float32/bf16 on CPU and fine-tuned
only within a strict wall-clock budget. Full fine-tuning is out of scope; LoRA
and head-only training are evaluated, and failures are documented.

| Host | CPU | RAM | Role |
|---|---|---|---|
| local | i5-9500T, 6C/6T | 15 GiB | features, training, inference |
| pc1 | i5-7500T, 4C/4T | 15 GiB | proxy server, capture; optional training |
| pc2 | 4x Cortex-A76 | 4 GiB | client only; not for training |

## 2. Data preparation

1. Validate the dataset manifest and feature schema.
2. Assign splits by session (train/val/calibration/test) and define holdout
   workload/fingerprint groups.
3. Fit categorical encoders and feature scalers on the training split only.
4. Cap/quantise sequences; produce masks.
5. Freeze a dataset version hash and record it in every training config.
6. Never use test or calibration data for hyperparameter selection.

## 3. Baselines

### 3.1 Tabular models

- Logistic regression (L2, standardised features).
- Random forest (500 trees, max depth tuned).
- XGBoost and LightGBM (early stopping on validation, class weighting).
- MLP (2 hidden layers, dropout, early stopping).

Hyperparameter search: small, documented grid or random search on validation.
Report the search space and selected values. Use 5 seeds where cheap; otherwise
3 seeds and report mean ± std.

### 3.2 Sequence models

- 1D CNN: 3 convolutional blocks, global pooling, dropout, dense head.
- Tiny Transformer: 2–4 layers, 4 heads, learned positional encoding, CLS
  token, dropout, dense head.
- Input: `(direction, log1p(size), log1p(dt))` tokens, max length 64/128, mask.
- Train with AdamW, early stopping, class weights; CPU-friendly batch sizes.

### 3.3 Screening/fusion

A two-stage design may use a cheap tabular model to route easy flows and the
sequence/LLM model for ambiguous ones. Evaluate latency and accuracy of the
fusion against each component. Do not assume fusion helps.

## 4. Qwen3.5-0.8B

### 4.1 Verification

Before training, verify:

- exact model ID `Qwen/Qwen3.5-0.8B`, license Apache-2.0, 0.8B parameters;
- tokenizer and chat template load;
- text-only forward pass works with the installed `transformers` version;
- memory footprint and tokens/second on CPU;
- whether `AutoModelForImageTextToText` or a text-only loading path is required.

Record the model revision hash and library versions.

### 4.2 Input serialisation

A compact, deterministic flow card:

```text
SYSTEM: You are a network flow classifier. Reply with exactly one label:
benign, suspected_proxy, known_proxy, vpn, unknown.
USER:
label_space=v1
duration_ms=123.4 packets=32 bytes_up=1200 bytes_down=45000
tls_version=1.3 ch_len=517 ciphers=16 ext=15 alpn=h2
first_packets=
U517:0.0 D1452:12.1 U120:13.0 D1452:13.2 ...
ASSISTANT:
```

The label token logits at the answer position give a class distribution. The
prompt is fixed; no chain-of-thought is requested. Numeric values are rounded
to reduce token count and overfitting.

### 4.3 Training variants

1. **Zero-shot / few-shot prompt** with a calibrated readout (no weight updates).
2. **Head-only:** freeze the backbone, pool the final hidden state, train a
   linear/MLP classification head. Cheapest and most stable on CPU.
3. **LoRA:** target attention/MLP projections in full-attention and MLP layers;
   rank 4–16, alpha 8–32, dropout 0.05; train 1–3 epochs with early stopping.
   Verify PEFT compatibility with the hybrid architecture; if unsupported,
   document and fall back to head-only.
4. **Full fine-tuning:** not attempted unless hardware changes; documented as
   infeasible.

Training budget: cap at 60–90 minutes per variant on the local CPU; checkpoint
every N steps; log loss, accuracy, calibration and throughput. If a variant
cannot finish, report the partial result and the failure.

### 4.4 Calibration

- Split calibration data from training/validation.
- Temperature scaling on logits for neural models; isotonic regression for
  tree/linear models if it improves ECE without distorting ranking.
- Report ECE (15 bins), Brier score, reliability diagram, and confidence
  histograms.
- Select abstention threshold on validation at a target risk (e.g., 1% or 5%);
  report coverage and risk on test.
- OOD: predictive entropy, max softmax, feature-space Mahalanobis distance;
  evaluate on a held-out class (e.g., SSH or VPN) not seen in training.

## 5. Experiment tracking

Each run directory contains:

```text
experiments/<run_id>/
  config.yaml
  dataset_manifest_sha256
  model_manifest.json
  train.log
  metrics.json
  calibration.json
  predictions.parquet
  environment.txt
```

`config.yaml` pins data version, features, split, model, hyperparameters, seed,
and resource limits. `environment.txt` records Python, library and model
versions. Predictions are retained for error analysis.

## 6. Reproducibility

- Fixed seeds for Python, NumPy, PyTorch.
- Deterministic data ordering; no shuffling across splits.
- Pin dependency versions in `pyproject.toml`/lockfile.
- Record hardware and thread counts.
- Provide a `make train`/CLI entry point and a smoke test on a tiny fixture.
- CI runs unit tests and a CPU-only smoke train on synthetic data; it does not
  download the full model.

## 7. Model selection policy

Select models on validation metrics at the operating point that matters:
recall at a fixed low FPR, plus calibration and latency. Do not select on test.
Report all baselines, including ones that fail or are slower. A simpler model
that matches a larger model is preferred for deployment.

## 8. Risks

| Risk | Mitigation |
|---|---|
| Overfitting on a small pilot | session splits, early stopping, report CIs |
| Qwen CPU training too slow | head-only first, LoRA cap, document |
| Tokenisation of numbers unstable | fixed formatting, rounding, vocabulary check |
| Class imbalance | weights/thresholds on train/val, report PR-AUC |
| Calibration overfits | separate calibration split, reliability plots |
| Model learns lab artefacts | excluded identity features, leakage tests |
