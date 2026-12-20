# Changelog

All notable changes to this project are documented here. The format follows
Keep a Changelog; the project uses semantic versioning for research releases.

## [0.4.0] — 2026-12-20

### Added

- `src/proxytrace/cli.py`: the offline CLI promised by the README and
  `pyproject.toml` entry point. Subcommands: `extract` (pcap -> per-flow
  JSONL), `prompt` (flow cards), `stats` (JSONL summary) and `score` (apply a
  saved tabular pipeline to a feature table). Passive and file-based only.
- `tests/`: 28 unit and integration tests over synthetic pcaps and TLS
  handshakes (pcap/flow reconstruction, ClientHello/JA3/JA4 parsing, feature
  extraction, prompt variants, CLI round-trip, splits/leakage/calibration).
  No captured traffic is required or stored.
- `.github/workflows/ci.yml`: ruff + pytest on Python 3.11 and 3.12.
- `docs/MODEL_CARD.md`: model card and pilot-dataset datasheet.
- `docs/REPRODUCTION.md`: environment, tests, dataset rebuild, baseline, LoRA
  and offline-scoring commands.
- `space/`: the static Hugging Face Space project page, published at
  <https://huggingface.co/spaces/braydos/proxytrace>. It presents the method,
  measured results, an explorer over the committed held-out predictions,
  the confound registry and reproduction commands.
- `training/baseline_fold.py --save-model NAME` persists a fitted pipeline and
  its feature list so the CLI can score new tables.

### Changed

- `TODO.md` statuses reconciled with committed evidence (2026-12-20).
- `pyproject.toml` version aligned with the changelog (0.3.0 -> 0.4.0) and the
  ruff configuration moved to `[tool.ruff.lint]`.
- Lint cleanup across `src/`, `training/`, `tests/` and `scripts/`.

## [0.3.0] — 2026-12-06

### Added

- `training/train_qwen_lora.py`: LoRA fine-tuning of Qwen3.5-0.8B with
  answer-only loss, full label-sequence scoring, calibration and held-out
  evaluation. Three independent folds trained and evaluated.
- `training/common.py`: shared session splits, leakage checks, metric set,
  isotonic/Platt calibration, FPR-targeted thresholds and cluster bootstrap CIs.
- `training/baseline_fold.py`: conventional classifiers on the identical fold.
- `training/chance_level.py`, `training/error_analysis.py`,
  `training/analyze_runs.py`: chance-level, per-class error and consolidated
  reporting.
- `docs/RESULTS.md`: measured results, confounds and limitations.
- Binary prompt and `full` / `no_timing` / `no_time` flow-card variants in
  `src/proxytrace/features/prompt.py`.

### Results

- LoRA reaches ROC-AUC 1.000 on all three held-out folds; the untuned base
  model reaches 0.615 on the calibration session (chance) and 0.60–0.90 on the
  test sessions. Fine-tuning does teach the task.
- Conventional classifiers, including a depth-1 decision stump, also reach
  ROC-AUC 1.000 on all three folds at roughly 1 000–3 000× lower latency. **No
  measurable benefit from the language model on this dataset.**
- The adapter flags all held-out non-TLS benign traffic (SSH, QUIC) as proxy in
  two of three folds, because no training split contains non-TLS benign traffic.
- Adapter scores are saturated (median margin 15–22 nats), which makes the
  FPR-1 % threshold degenerate.

### Fixed

- Gradient accumulation scaled the final, short accumulation group of each
  epoch by `grad_accum` instead of its actual size.

### Notes

- Three confounds were identified and are documented in `docs/FINDINGS.md`:
  SYN RTT is a LAN topology artefact (L004), the `matched-*` sessions are not
  client-matched (L005), and REALITY shares a JA4 fingerprint with the uTLS
  client (L006).

## [0.2.0] — 2026-12-06

### Added

- Deployed the Xray v26.11.9 REALITY/VLESS/XTLS Vision server on pc1 and the
  client inside an isolated network namespace on pc2, without disturbing
  Pi-hole.
- Capture orchestrator and workload runner for labelled proxy/direct traffic
  (small GET, HTML, API, 1 MiB/10 MiB download, upload, slow stream, concurrent
  requests, WebSocket, SSH and QUIC).
- Nine matched pilot sessions with 124 labelled captures (130 reconstructed
  flows), per-capture SHA-256 hashes and dataset manifests: chrome-lan,
  chrome-utls, firefox-lan, safari-lan, matched-chrome, matched-firefox,
  wan10, wan30 and lossy. Classes: reality 66, https 19, utls 15, api 10,
  download 8, http2 3, websocket 3, quic 2, ssh 2, upload 2.
- Two-capture smoke session and manifest confirming the capture path.
- Session-split tabular baseline harness with calibration metrics and preview
  runs.
- Qwen flow-card prompt and embedding harness (no results yet).
- Initial pcap flow reconstruction, cleartext TLS ClientHello/ServerHello
  parsing (JA3/JA4) and metadata-only feature extraction.
- `scripts/build_dataset.py` builds a flow-level table and feature manifest
  from labelled captures.

### Notes

- The pilot used owned laboratory hosts and public test endpoints only.
- Raw pcaps remain untracked; metadata, manifests and hashes are committed.
- Baseline and Qwen harnesses are early; preview metrics use a very small
  test split and are not reported as results.
- Vendored AnyJev v0.3.0 as an optional reference (Apache-2.0, upstream
  commit `35311c5`).

## [0.1.0] — 2026-12-06

### Added

- Initial research foundation: research paper, plan, architecture, methodology,
  literature review, threat model, dataset/training/evaluation plans, lab setup,
  findings registry, references, TODO and security policy.
- Repository skeleton for capture, flows, features, classifiers, inference,
  policy, training, benchmarks, evidence and reports.
- Verified environment inventory: local controller, pc1 (x86_64 Xray server),
  pc2 (ARM64 client / Pi-hole), LAN topology and capture constraints.
- Protocol analysis from pinned Xray-core v26.11.9 and REALITY source:
  REALITY session-ID authentication, server checks and fallback, Vision padding
  and direct-copy path, uTLS fingerprint presets, hybrid X25519MLKEM768.
- Verified references with URLs, versions and access dates.
- Findings registry separating confirmed facts, open hypotheses, rejected claims
  and unverified context claims.

### Notes

- Experimental results are pending. No performance claims are made.
- Qwen3.5-0.8B identity/license verified; CPU loading and training are pending.
- The laboratory proxy is not yet deployed at the time of this entry.

## [Unreleased]

- Feature pipeline and baseline models.
- Qwen training/calibration experiments.
- Passive detection engine.
- Additional fingerprint and netem sessions.
