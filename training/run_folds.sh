#!/usr/bin/env bash
# Sequential fold runner. Waits for any running trainer to finish first so that
# the CPU is never oversubscribed (this host has 6 cores and no GPU).
set -uo pipefail
cd /home/bh/ProxyTrace-0.8B

PY=.venv/bin/python

while pgrep -f "training/train_qwen_lora.py" >/dev/null; do sleep 30; done

run () {
  local name="$1"; shift
  echo "=== $(date -u +%H:%M:%S) starting $name ==="
  $PY training/train_qwen_lora.py "$@" --out "experiments/$name" \
      > "/tmp/opencode/$name.out" 2>&1
  echo "=== $(date -u +%H:%M:%S) finished $name (exit $?) ==="
}

# Fold 3: client-matched test session (curl on both sides) under emulated WAN.
run lora-fold3-chrome-wan10 \
    --test-session chrome-wan10 --cal-session chrome-lan \
    --epochs 4 --max-steps 80 --lr 1e-4 --r 8 --seed 0 \
    --prompt-variant no_timing --eval-batch 4

# Fold 2: matched-download test session.
run lora-fold2-matched-download \
    --test-session matched-download --cal-session chrome-lan \
    --epochs 4 --max-steps 80 --lr 1e-4 --r 8 --seed 0 \
    --prompt-variant no_timing --eval-batch 4

# Ablation: same fold as fold 3 but with the timing fields (SYN RTT, IAT)
# restored in the prompt, to measure how much of the score is a topology
# artefact rather than a proxy characteristic.
run lora-fold3-chrome-wan10-timing \
    --test-session chrome-wan10 --cal-session chrome-lan \
    --epochs 4 --max-steps 80 --lr 1e-4 --r 8 --seed 0 \
    --prompt-variant full --eval-batch 4

echo "=== $(date -u +%H:%M:%S) all folds complete ==="
