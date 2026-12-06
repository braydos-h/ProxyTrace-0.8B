# Research Plan

**Version:** 0.1 (2026-12-06)
**Owner:** ProxyTrace project
**Status:** Phase 0/1 in progress; laboratory provisioning and pilot collection next.

## 1. Objective

Produce a scientifically defensible, reproducible answer to five questions:

1. Which passive, non-decrypted features carry information about Xray
   VLESS + REALITY + XTLS Vision traffic after laboratory artefacts are removed?
2. How do those features behave under workload, client-fingerprint and network
   variation?
3. Does XTLS Vision suppress the nested-TLS burst signature?
4. Can Qwen3.5-0.8B be a calibrated, low-latency System 1 classifier, and how
   does it compare with conventional baselines?
5. What is the operational false-positive cost at realistic base rates, and
   where does the detector fail?

## 2. Work Breakdown and Milestones

### M0 — Research foundation (Phase 0)

**Tasks:** read `context.md`; verify claims; literature review; write paper,
plan, architecture, methodology, threat model, dataset/training/evaluation
plans, lab setup, TODO, references, findings, changelog; create repository
structure; CI; initial commit.

**Completion criteria:** documents exist, citations resolve to primary sources,
no fabricated results, repository committed and pushed.

**Status:** in progress.

### M1 — Protocol analysis (Phase 1)

**Tasks:** inspect Xray-core and REALITY source; document TCP/TLS/REALITY/
VLESS/Vision flow; enumerate visible/hidden fields; derive candidate features;
record version-pinned source references; identify active-probe behaviour.

**Completion criteria:** protocol section reviewed against source; candidate
features mapped to observable fields; unknowns listed in FINDINGS.

**Status:** source inspection started; Xray v26.11.9 selected.

### M2 — Laboratory (Phase 2)

**Tasks:** provision pc1 Xray server; pc2 isolated netns client; generate keys/
UUID outside Git; verify authenticated proxy and unauthenticated fallback;
install capture; verify time sync; document topology, versions, configs,
verification, cleanup.

**Completion criteria:** `curl` through the proxy returns the server's egress
identity; direct probe of the server receives the camouflage target's
certificate/behaviour; captures contain both directions; Pi-hole unaffected;
cleanup script restores state.

**Status:** pending.

### M3 — Pilot dataset (Phase 3)

**Tasks:** implement experiment orchestrator; collect 5+ sessions per class;
include direct HTTPS, HTTP/2, downloads, API, long-lived TLS/WebSocket, SSH;
vary workloads, fingerprints, netem conditions; record metadata and hashes;
validate labels and leakage.

**Completion criteria:** manifest validates; at least 100 positive and 150
negative flows with usable TLS handshakes; session split defined; no secrets in
repo; pilot report written.

**Status:** pending.

### M4 — Features (Phase 4)

**Tasks:** pcap parsing; bidirectional flow reconstruction; TLS ClientHello/
ServerHello parsing; JA3/JA4; packet-size/timing sequences; early windows;
burst statistics; feature schema; ablation groups; leakage audit.

**Completion criteria:** deterministic extraction; schema validation; unit tests;
features reproducible from pcaps; no IP/port/SNI identity in primary model;
ablation configs defined.

**Status:** pending.

### M5 — Baselines and Qwen (Phases 5–7)

**Tasks:** train logistic regression, RF, XGBoost/LightGBM, MLP, CNN, tiny
Transformer; verify Qwen3.5-0.8B load and text path; implement serialisation;
head-only and LoRA fine-tuning as feasible; calibrate; measure latency/RAM.

**Completion criteria:** all models trained from pinned configs with fixed seeds;
results in `experiments/`; calibration reported; failed approaches documented.

**Status:** pending.

### M6 — Evaluation (Phase 8)

**Tasks:** session-level and cross-distribution evaluation; base-rate analysis;
host aggregation simulation; confidence intervals; failure taxonomy;
cross-version test if a second Xray/uTLS build can be obtained.

**Completion criteria:** evaluation report with real numbers, confusion
matrices, calibration plots and explicit limitations.

**Status:** pending.

### M7 — Detection engine (Phase 9)

**Tasks:** offline CLI; passive live mode; flow table; feature extraction;
screening; model inference; calibration; policy engine (shadow default);
structured JSONL events; allowlist; tests; latency benchmark.

**Completion criteria:** end-to-end demo on a held-out capture; no blocking by
default; audit log; documented thresholds; rollback.

**Status:** pending.

### M8 — Publication and extension (Phase 10)

**Tasks:** update paper with results; publish sanitised evidence; model card;
reproduction guide; issue/milestone hygiene; plan future protocols (Shadowsocks,
Trojan, VMess, Hysteria2, TUIC, WireGuard, OpenVPN, Tor).

**Completion criteria:** paper results section complete; repository reproducible
from a clean checkout; no unsupported protocol claims.

**Status:** pending.

## 3. Dependencies

```text
M0 -> M1 -> M2 -> M3 -> M4 -> M5 -> M6 -> M7 -> M8
                 \-> M4 (can start parser before full dataset)
                      \-> M5 baselines can start on synthetic fixtures
```

M2 depends on pc1/pc2 availability and sudo; M3 depends on a working proxy and
capture; M5 depends on features; M7 depends on a validated model.

## 4. Experimental Matrix (pilot)

| Factor | Levels |
|---|---|
| Class | reality, https_h1, https_h2, download, api, websocket, ssh |
| Client fingerprint | chrome, firefox, safari, ios, randomized (subset) |
| Workload | small GET, JSON API, 1 MB down, 10 MB down, 1 MB up, slow stream, concurrent, long-lived |
| Network | baseline LAN, +10 ms, +30 ms +5 ms jitter, 0.5% loss |
| Session | at least 3 independent capture sessions per cell where feasible |
| Vantage | client-side, server-side |

Full factorial is infeasible; use a balanced core with targeted extensions. The
manifest records the actual realised matrix.

## 5. Risks and Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Lab artefacts leak class (IP/port/RTT) | Inflated results | Exclude identity features; match RTT with netem; session splits; ablation |
| Small dataset overfits | Unreliable conclusions | Pilot is explicitly preliminary; report CIs; hold out sessions/workloads |
| Pi-hole disruption | LAN outage | Netns isolation; no changes to pihole-FTL; cleanup script; test DNS first |
| Secrets committed | Security incident | Secrets in `~/.config/proxytrace`, `.gitignore`, secret scan, rotate on exposure |
| Qwen CPU training too slow | Incomplete model comparison | Head-only/LoRA first; cap steps; document feasibility; compare at equal latency |
| Xray version drift | Non-reproducible | Pin release + SHA256; record config hash; archive configs |
| External endpoints unavailable | Missing negatives | Cache/download controlled assets on pc1; local TLS/WSS services as fallback |
| Capture clocks differ | Bad merged features | Per-vantage features; NTP check; never merge timestamps across hosts |

## 6. Decision Log

Architectural decisions are recorded in `docs/ARCHITECTURE.md` and
`CHANGELOG.md`. Major decisions requiring evidence:

- **D1:** Use pc1 as server and pc2 netns as client (rather than local host).
  Rationale: local host lacks capture privileges; pc2 isolation protects Pi-hole.
- **D2:** Primary model excludes destination IP/port/SNI identity. Rationale:
  these are laboratory artefacts and would not generalise.
- **D3:** Session-level splits. Rationale: random splits leak workload/session
  fingerprints.
- **D4:** Qwen3.5-0.8B text path, not vision. Rationale: inputs are structured
  flow metadata, not images.
- **D5:** Shadow-mode default. Rationale: false-positive cost and ethics.

## 7. Definition of Done

The project is complete for this iteration when:

- the laboratory is reproducible from documented commands;
- the pilot dataset and features pass integrity/leakage checks;
- at least three baseline families and the Qwen model have measured results;
- calibration and base-rate analysis are reported;
- the detection engine runs end-to-end in passive mode;
- the paper's results section contains only measured numbers;
- the repository is committed, pushed and free of secrets.
