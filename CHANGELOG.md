# Changelog

All notable changes to this project are documented here. The format follows
Keep a Changelog; the project uses semantic versioning for research releases.

## [0.2.0] — 2026-12-06

### Added

- Deployed the Xray v26.11.9 REALITY/VLESS/XTLS Vision server on pc1 and the
  client inside an isolated network namespace on pc2, without disturbing
  Pi-hole.
- Capture orchestrator and workload runner for labelled proxy/direct traffic
  (small GET, HTML, API, 1 MiB/10 MiB download, upload, slow stream, concurrent
  requests, WebSocket, SSH and QUIC).
- Chrome/LAN pilot session with 40 labelled captures, per-capture SHA-256
  hashes and a dataset manifest. Classes: reality 17, https 6, download 4,
  api 3, http2 2, quic 2, ssh 2, upload 2, websocket 2.
- Two-capture smoke session and manifest confirming the capture path.
- Initial pcap flow reconstruction, cleartext TLS ClientHello/ServerHello
  parsing (JA3/JA4) and metadata-only feature extraction.
- `scripts/build_dataset.py` builds a flow-level table and feature manifest
  from labelled captures.

### Notes

- The pilot used owned laboratory hosts and public test endpoints only.
- Raw pcaps remain untracked; metadata, manifests and hashes are committed.
- Training, baselines and evaluation are not implemented yet.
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
