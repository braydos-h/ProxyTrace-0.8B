# Changelog

All notable changes to this project are documented here. The format follows
Keep a Changelog; the project uses semantic versioning for research releases.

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

- Laboratory deployment and pilot dataset.
- Feature pipeline and baseline models.
- Qwen training/calibration experiments.
- Passive detection engine.
