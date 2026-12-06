#!/usr/bin/env bash
# Second stage: re-run fold 1 with the corrected gradient-accumulation scaling
# so that every reported fold uses identical code. Waits for stage 1 to finish.
set -uo pipefail
cd /home/bh/ProxyTrace-0.8B

while pgrep -f "training/train_qwen_lora.py" >/dev/null \
   || pgrep -f "training/run_folds.sh" >/dev/null; do sleep 30; done

echo "=== $(date -u +%H:%M:%S) starting lora-fold1-matched-chrome (fixed) ==="
.venv/bin/python training/train_qwen_lora.py \
    --test-session matched-chrome --cal-session chrome-lan \
    --epochs 4 --max-steps 80 --lr 1e-4 --r 8 --seed 0 \
    --prompt-variant no_timing --eval-train --eval-batch 4 \
    --out experiments/lora-fold1-matched-chrome-fixed \
    > /tmp/opencode/lora-fold1-fixed.out 2>&1
echo "=== $(date -u +%H:%M:%S) finished (exit $?) ==="
