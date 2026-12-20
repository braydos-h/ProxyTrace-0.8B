# Reproduction Guide

Everything here runs offline. Captures and model weights are not committed;
each step says what has to be restored first.

## 1. Environment

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'          # tests, lint, tabular models
.venv/bin/pip install -e '.[dev,ml]'       # adds torch/transformers/peft for Qwen runs
```

## 2. Tests and lint

```bash
.venv/bin/ruff check src training tests scripts
.venv/bin/pytest -q
```

The test suite generates synthetic pcaps in process; it needs no captures.

## 3. Rebuild the feature table (needs the pcaps)

Raw captures are not in the repository. Restore them from the lab (or re-run
`lab/traffic_generation/run_pilot.py` against the testbed described in
`docs/LAB_SETUP.md`), then:

```bash
.venv/bin/python scripts/build_dataset.py \
    --manifests datasets/manifests/pilot-v1.json \
    --out datasets/features/pilot-v1
```

The committed manifests record the expected output hashes.

## 4. Baselines

```bash
.venv/bin/python training/baseline_fold.py \
    --test-session matched-chrome --cal-session chrome-lan \
    --feature-group shape --drop-rtt \
    --save-model logreg \
    --out experiments/baseline-fold1-shape-nortt
```

`--save-model <name>` writes `model.joblib` plus `model_meta.json` so the
offline CLI can score new feature tables without retraining.

## 5. Qwen LoRA fold

```bash
.venv/bin/python training/train_qwen_lora.py \
    --test-session matched-chrome --cal-session chrome-lan \
    --epochs 4 --max-steps 80 --lr 1e-4 --r 8 --seed 0 \
    --prompt-variant no_timing --eval-train --eval-batch 4 \
    --out experiments/lora-fold1-matched-chrome
```

Requires a local copy of `Qwen/Qwen3.5-0.8B` at `models/Qwen3.5-0.8B`
(CPU-only is supported; 80 steps take ~24 min on 6 threads).

`training/run_folds.sh` and `training/run_folds2.sh` run the full sequence used
in `docs/RESULTS.md`.

## 6. Offline scoring

```bash
# pcap -> per-flow JSONL features
.venv/bin/proxytrace extract --pcap evidence/pcaps/sample.pcap --out /tmp/flows.jsonl

# flow cards for inspection
.venv/bin/proxytrace prompt --flows /tmp/flows.jsonl --variant no_timing --limit 5

# tabular model on a feature table
.venv/bin/proxytrace score \
    --model experiments/baseline-fold1-shape-nortt/model.joblib \
    --table datasets/features/pilot-v1/flows.parquet \
    --out /tmp/scores.csv --threshold 0.5
```

## 7. Expected results

`docs/RESULTS.md` records every measured number with the command that produced
it. `docs/MODEL_CARD.md` summarises the model and dataset. An identical run
should reproduce the same held-out ROC-AUC (1.000 on all three folds) and the
same documented limitations.
