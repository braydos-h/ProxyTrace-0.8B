# Evaluation Plan

## 1. Principles

- Report operational quantities, not just accuracy.
- Evaluate on held-out sessions, not random flows.
- Report uncertainty and failure cases.
- Calibrate confidence empirically.
- Separate per-flow detection from host-level aggregation.
- Never claim protocol-invariant detection from one configuration.

## 2. Metrics

For binary proxy-vs-benign:

- TPR/recall at FPR = 1e-1, 1e-2, 1e-3.
- Precision, F1 at the selected operating point.
- ROC-AUC and PR-AUC.
- False positives per million benign flows (FPPM).
- Confusion matrix at the selected threshold.
- Expected calibration error (ECE, 15 bins), Brier score, reliability diagram.
- Abstention rate, coverage and risk at the abstention threshold.
- Detection latency: packets/time to first correct decision.

For multi-class:

- Per-class precision/recall/F1, macro and weighted averages.
- Confusion matrix; specifically `reality` vs `vpn` vs `https` confusions.

For resources:

- Median and p95 inference latency per flow.
- Flows per second (single process, N threads).
- Peak RSS, CPU utilisation, model load time.
- For Qwen: prompt tokens/s, generated tokens/s, memory.

## 3. Base-rate analysis

Accuracy is misleading when proxies are rare. For a base rate \(p\) and
observed FPR \(f\), the false-positive count per true positive is:

\[
\frac{(1-p)f}{p \cdot \mathrm{TPR}}
\]

Report this at \(p = 10^{-2}, 10^{-3}, 10^{-4}, 10^{-5}\). Also report false
positives per 1,000 endpoints/day under an explicit assumption about benign
flows per endpoint per day (e.g., 1,000). State the assumption.

Host-level aggregation: for each destination, accumulate flow scores over a
time window; classify the host positive if at least \(k\) of \(n\) flows exceed
a threshold. Report per-host precision/recall and compare with per-flow. This
follows the NDSS 2024 result that host aggregation can reduce false positives.

## 4. Splits and generalisation tests

| Test | Train | Test | Purpose |
|---|---|---|---|
| In-distribution | sessions A–C | session D | baseline generalisation |
| Cross-workload | all but 10 MB down | 10 MB down | workload shift |
| Cross-fingerprint | chrome/firefox/safari | ios/randomized | fingerprint shift |
| Cross-version | Xray vA | Xray vB (if available) | implementation drift |
| Cross-class/OOD | reality + benign | SSH/VPN/QUIC held out | unknown detection |
| Early window | full flows | first 10/20/50 packets, 250/1000 ms | deployability |

No test session may overlap a training session. The manifest records the split
rule and the realised counts.

## 5. Ablations

- Feature groups: G1 handshake, G2 sequence, G3 aggregates, G4 early, G5 context
  (reported separately, not in primary).
- Observation windows: full, first 10/20/50 packets, first 250/1000/3000 ms.
- Sequence length: 16/32/64/128.
- TLS metadata only vs no TLS metadata.
- With/without JA3/JA4.
- With/without Vision padding (if a non-Vision configuration can be built).
- Model families at equal latency.

Ablations use the same splits and seeds. Report deltas with confidence intervals
where possible.

## 6. Calibration and abstention evaluation

- Reliability diagram with 15 equal-frequency or equal-width bins (state which).
- ECE and maximum calibration error.
- Brier score and log loss.
- Risk–coverage curve: sort by confidence, abstain on the least confident, plot
  error among retained predictions.
- Compare uncalibrated vs calibrated; report the calibration method and fit
  split.
- OOD: evaluate entropy/Mahalanobis on a held-out class and on a different
  network profile; report AUROC for OOD detection.

## 7. Statistical uncertainty

- Bootstrap 95% confidence intervals over flows (1,000 resamples), clustered by
  session where appropriate.
- For small classes, report exact counts and avoid over-interpreting.
- Report all seeds for neural models; mean ± std.
- Do not report a single lucky run as the result.

## 8. Error analysis

Sample false positives and false negatives; categorise:

- short flows with incomplete handshake;
- CDN/Cloudflare overlap;
- HTTP/2 multiplexing;
- long-lived WebSocket/SSE;
- high jitter/loss;
- VPN confusion;
- uTLS fingerprint drift;
- Vision padding/direct-copy transition;
- capture artefacts.

Each category gets a count and a representative, sanitised example. Document
conditions where the system cannot reliably distinguish classes.

## 9. Cross-version and cross-environment

If a second Xray/uTLS build can be obtained, train on vA and test blind on vB.
If a second network path (e.g., a public VPS) is available, repeat a subset.
Otherwise state the limitation explicitly and avoid generalisation claims.

## 10. Reporting artefacts

- `reports/<run>/metrics.json`
- `reports/<run>/confusion_matrix.png`
- `reports/<run>/reliability.png`
- `reports/<run>/risk_coverage.png`
- `reports/<run>/latency.json`
- `reports/<run>/README.md` with commands and interpretation

All numbers in the paper must be traceable to a run directory and commit hash.
