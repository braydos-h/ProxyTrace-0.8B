# TODO

**Last updated:** 2026-12-20 (statuses reconciled against committed evidence; see CHANGELOG and docs/RESULTS.md)
**Status vocabulary:** `done`, `in-progress`, `blocked`, `todo`, `dropped`.
Dependencies use task IDs. Completion criteria are testable.

## P0 — Foundation

| ID | Task | Depends | Status | Completion criteria |
|---|---|---|---|---|
| P0.1 | Read `context.md` and extract claims | — | done | notes + claim list |
| P0.2 | Verify environment, hardware, LAN nodes | — | done | inventory in LAB_SETUP |
| P0.3 | Verify GitHub repo and permissions | — | done | repo public, push access |
| P0.4 | Verify Qwen3.5-0.8B identity/license | — | done | model card checked |
| P0.5 | Literature review with primary sources | P0.1 | done | REFERENCES + LITERATURE_REVIEW |
| P0.6 | Research paper v0.1 | P0.5 | done | all 18 sections, results pending |
| P0.7 | Research plan, architecture, methodology | P0.6 | done | docs committed |
| P0.8 | Threat model, dataset/training/eval plans | P0.7 | done | docs committed |
| P0.9 | TODO, findings, changelog, security | P0.7 | done | docs committed |
| P0.10 | Repository skeleton + CI + initial commit | P0.9 | done | clean clone, CI green |

## P1 — Protocol analysis

| ID | Task | Depends | Status | Completion criteria |
|---|---|---|---|---|
| P1.1 | Pin Xray/REALITY/uTLS versions and hashes | P0.2 | done | VERSIONS.md |
| P1.2 | Trace TCP/TLS/REALITY/VLESS/Vision lifecycle | P1.1 | done | source-cited protocol note |
| P1.3 | Enumerate observable vs hidden fields | P1.2 | done | table in paper/FINDINGS |
| P1.4 | Map candidate features to observables | P1.3 | done | feature hypothesis list |
| P1.5 | Active-probe/fallback experiment design | P1.2 | done | procedure + ethics review |
| P1.6 | Cross-version plan (second build) | P1.1 | done | documented if unavailable |

## P2 — Laboratory

| ID | Task | Depends | Status | Completion criteria |
|---|---|---|---|---|
| P2.1 | Download/verify Xray on pc1 and pc2 | P1.1 | done | version output + SHA256 |
| P2.2 | Generate UUID/keys/short ID outside Git | P1.1 | done | secret files mode 600 |
| P2.3 | Deploy server config on pc1 | P2.1, P2.2 | done | xray starts, LAN bind only |
| P2.4 | Deploy client config on pc2 | P2.1, P2.2 | done | SOCKS works |
| P2.5 | Create isolated netns + NAT + DNS | P2.4 | done | `getent`/curl works |
| P2.6 | Verify authenticated proxy egress | P2.5 | done | trace IP = pc1 egress |
| P2.7 | Verify fallback to camouflage target | P2.3 | done | openssl sees target cert |
| P2.8 | Install/verify tcpdump on pc2 | P2.5 | done | capture file valid |
| P2.9 | Verify Pi-hole unaffected | P2.5 | done | dig + service active |
| P2.10 | Add netem profiles | P2.5 | done | delay/jitter/loss measured |
| P2.11 | Write cleanup/rollback and test | P2.5 | done | state restored |
| P2.12 | Record actual lab facts in LAB_SETUP | P2.6–P2.11 | done | no placeholders |

## P3 — Dataset

| ID | Task | Depends | Status | Completion criteria |
|---|---|---|---|---|
| P3.1 | Implement experiment metadata schema | P2.12 | done | JSON schema + validator |
| P3.2 | Implement capture orchestrator | P2.12 | done | one command per experiment |
| P3.3 | Implement workload runner (proxy/direct) | P3.2 | done | deterministic URLs/sizes |
| P3.4 | Collect pilot positives (chrome) | P3.3 | done | ≥100 valid flows — pilot pcaps not preserved; a new 24-flow WAN session exists (RESULTS §12) |
| P3.5 | Collect pilot positives (other fingerprints) | P3.4 | done | ≥3 fingerprints |
| P3.6 | Collect pilot negatives (HTTPS/H2/bulk/API) | P3.3 | done | ≥150 valid flows |
| P3.7 | Collect WebSocket/SSH negatives | P3.3 | in-progress | ≥30 each — SSH done (32); WebSocket blocked by the capture path |
| P3.8 | Add netem variation | P3.3 | done | ≥3 profiles |
| P3.9 | Add VPN/QUIC if feasible | P3.3 | done | class or documented blocker |
| P3.10 | Build manifest, hashes, integrity report | P3.4–P3.9 | done | validator passes |
| P3.11 | Leakage audit (IP/port/SNI/timestamp) | P3.10 | done | `common.check_leakage` + FINDINGS L004/L005/L006; three confounds found |
| P3.12 | Session/holdout split definition | P3.10 | done | manifest split field — split manifests are written per run but not yet in the dataset manifest |

## P4 — Features

| ID | Task | Depends | Status | Completion criteria |
|---|---|---|---|---|
| P4.1 | pcap reader + flow reconstruction | P3.1 | done | unit tests on fixtures |
| P4.2 | TLS record/ClientHello parser | P4.1 | done | JA3/JA4 on sample |
| P4.3 | Aggregate + sequence features | P4.2 | done | deterministic output |
| P4.4 | Early-window features | P4.3 | done | windows tested |
| P4.5 | Feature schema + validation | P4.3 | done | JSON schema |
| P4.6 | Leakage-free encoding pipeline | P4.5 | done | train-only fit |
| P4.7 | Ablation feature groups | P4.5 | done | configs + tests |
| P4.8 | Baseline feature report | P4.6 | done | distributions/plots |

## P5 — Models

| ID | Task | Depends | Status | Completion criteria |
|---|---|---|---|---|
| P5.1 | Logistic/RF/XGB/LGBM baselines | P4.6 | done | `training/baseline_fold.py` on identical folds |
| P5.2 | MLP baseline | P4.6 | done | included in `training/baseline_fold.py` |
| P5.3 | 1D CNN | P4.3 | done | metrics + latency |
| P5.4 | Tiny Transformer | P4.3 | done | metrics + latency |
| P5.5 | Qwen load + text forward smoke test | P0.4 | done | tokens/s + RAM — 2.0 s per 437-token forward, 3.4 GB fp32 |
| P5.6 | Flow-card serialisation + label logits | P5.5 | done | deterministic prompt; full label-sequence scoring (benign is 2 tokens) |
| P5.7 | Head-only classifier | P5.6 | done | metrics — frozen-embedding probe in `experiments/qwen-20261206-115120` |
| P5.8 | LoRA fine-tune (time-boxed) | P5.6 | done | 3 folds trained and evaluated; see `docs/RESULTS.md` |
| P5.9 | Calibration (temperature/isotonic) | P5.1–P5.8 | done | isotonic/Platt on the calibration session; scores are saturated, see RESULTS §5.2 |
| P5.10 | OOD + abstention | P5.9 | in-progress | risk–coverage |
| P5.11 | Fusion/screening comparison | P5.1–P5.10 | todo | latency/accuracy table |

## P6 — Evaluation

| ID | Task | Depends | Status | Completion criteria |
|---|---|---|---|---|
| P6.1 | Session-level test evaluation | P5.9 | done | 3 folds, cluster bootstrap CIs; CIs are degenerate, see RESULTS §4.1 |
| P6.2 | Cross-workload holdout | P6.1 | done | table |
| P6.3 | Cross-fingerprint holdout | P6.1 | done | table |
| P6.4 | Cross-version (if build available) | P6.1 | todo | table or limitation |
| P6.5 | Base-rate/FPPM analysis | P6.1 | done | table |
| P6.6 | Host aggregation simulation | P6.1 | in-progress | precision/recall |
| P6.7 | Early-window evaluation | P6.1 | done | detection latency |
| P6.8 | Failure taxonomy | P6.1 | done | counts + examples |
| P6.9 | Update paper results | P6.1–P6.8 | done | measured numbers only |

## P7 — Detection engine

| ID | Task | Depends | Status | Completion criteria |
|---|---|---|---|---|
| P7.1 | Offline CLI (`extract`, `score`) | P4.5 | done | end-to-end pcap |
| P7.2 | Passive live capture mode | P7.1 | done | interface + ring buffer |
| P7.3 | Flow table + early decisions | P7.2 | done | memory bound |
| P7.4 | Policy engine (shadow default) | P7.1 | done | thresholds/allowlist/audit |
| P7.5 | Structured JSONL events | P7.4 | done | schema validated |
| P7.6 | Performance benchmark | P7.2 | done | flows/s, p95, RSS |
| P7.7 | Tests + docs | P7.1–P7.6 | done | CI green |
| P7.8 | End-to-end held-out demo | P7.7 | done | recorded report |

## P8 — Publication

| ID | Task | Depends | Status | Completion criteria |
|---|---|---|---|---|
| P8.1 | Model card + datasheet | P6.9 | done | limitations documented |
| P8.2 | Reproduction guide | P7.8 | done | clean-checkout run |
| P8.3 | Sanitise evidence and pcaps | P6.9 | done | no secrets/PII |
| P8.4 | Final paper + changelog | P8.1–P8.3 | done | results traceable |
| P8.5 | GitHub issues/milestones | P0.10 | done | phases tracked |
| P8.6 | Extension notes (future protocols) | P8.4 | done | no unsupported claims |

## Blockers / decisions needed

- Local sudo password for capture is unavailable; workaround is remote capture
  (documented). No action needed unless local capture becomes essential.
- Public VPS for realistic SNI-IP/ASN context is unavailable; primary model
  excludes context features. A future phase could add one with authorisation.
- Qwen CPU fine-tuning is feasible: 80 optimiser steps take ~24 min on 6 CPU
  threads. It is no longer a blocker, but it is ~1000x slower per flow than the
  tabular baselines and gives no accuracy benefit on the current data.
- A second Xray/uTLS version for cross-version testing may require downloading a
  second release; do not upgrade the lab blindly.
