# Methodology

## 1. Research design

This is a controlled laboratory measurement study with a machine-learning
evaluation component. The unit of analysis is a bidirectional TCP flow. The
intervention is the traffic class (REALITY/VLESS/Vision vs matched benign
traffic); the outcomes are classification metrics, calibration and resource
cost.

The design follows three principles:

1. **Ground truth by construction.** Every flow comes from a scripted
   experiment whose class, workload, client, server, fingerprint and network
   conditions are recorded before capture.
2. **Leakage control.** Identity and laboratory artefacts are removed from the
   primary feature set; splits are by session and workload.
3. **Reproducibility.** Versions, configs, seeds, hashes and commands are
   recorded; negative results are retained.

## 2. Laboratory roles

| Role | Host | Purpose |
|---|---|---|
| Controller/analysis | local workstation | orchestration, features, training, evaluation |
| Proxy server | pc1 (x86_64) | Xray REALITY endpoint, server-side capture, controlled TLS/WSS endpoints |
| Client/workload | pc2 (ARM64) network namespace | Xray client, traffic generation, client-side capture |
| Monitoring | pc1 + pc2 netns | two-vantage packet capture |

The client namespace is isolated so that Pi-hole on pc2 is not disturbed. The
namespace has a veth pair, NAT to the LAN, controlled DNS and optional `netem`.
The server is bound to the LAN address only; no port forwarding is configured.

## 3. Traffic classes and labels

Primary label space (versioned):

| Label | Description | Example |
|---|---|---|
| `reality` | Xray VLESS + REALITY + XTLS Vision over TCP | browser-like Chrome fingerprint |
| `https` | Direct HTTPS to a public site | Cloudflare, GitHub, Wikipedia |
| `http2` | Direct HTTPS with HTTP/2 | API/CDN endpoints |
| `download` | Large direct HTTPS transfer | speed test, package mirror |
| `upload` | Direct HTTPS upload | speed test POST |
| `websocket` | Long-lived TLS WebSocket | echo server or controlled WSS |
| `ssh` | Direct SSH | pc1 SSH |
| `vpn` | WireGuard/OpenVPN, if provisioned | separate tunnel |
| `quic` | HTTP/3/QUIC, if tooling permits | separate UDP class |

The model may be trained on a coarser binary target (`proxy` vs `benign`) and a
multi-class target. `vpn` is not merged into `proxy`; it is reported separately.

## 4. Experiment protocol

For each experiment:

1. Assign an ID `YYYYMMDD-HHMMSS-<class>-<workload>-<fingerprint>-<netem>`.
2. Verify the proxy with a small request; record the egress IP and trace.
3. Start client-side capture (pc2 netns) and server-side capture (pc1).
4. Run the workload from a fresh process; ensure a new TCP connection unless
   the workload explicitly tests reuse.
5. Stop captures; compute SHA256; record sizes and packet counts.
6. Validate that the pcap contains a complete handshake, both directions, and
   the expected destination.
7. Write metadata JSON and append to the session manifest.
8. Copy captures to the controller; do not leave large files on pc2.

Each capture session is a block of experiments run close in time under the same
software/network configuration. Sessions are the primary split unit.

## 5. Positive-traffic protocol

Server: Xray-core v26.11.9, VLESS inbound, REALITY, TCP, `xtls-rprx-vision`,
target `www.cloudflare.com:443`, one UUID, one short ID, X25519 key pair
generated locally. Client: same version, SOCKS5 inbound on `127.0.0.1:1080`,
VLESS outbound with `security=reality`, `flow=xtls-rprx-vision`, `fp` varied
(chrome, firefox, safari, ios, randomized), `serverName=www.cloudflare.com`.

Workloads:

- small HTTPS GET (`/cdn-cgi/trace`, `/`, API JSON);
- 1 MB and 10 MB downloads;
- 1 MB upload;
- rate-limited stream (simulates video/streaming);
- 5 concurrent requests;
- long-lived request with delayed response;
- connection reuse (HTTP keep-alive) and separate connections.

Each workload is run through the proxy and directly, where the destination is
reachable directly, to create matched pairs. Direct requests use the same URL,
headers and size where possible.

## 6. Negative-traffic protocol

Negative traffic is generated from the same client namespace, with the same
`netem` profile, to public endpoints and controlled local endpoints:

- Cloudflare, GitHub, Wikipedia, Debian/Ubuntu mirrors, package registries;
- HTTP/1.1 and HTTP/2, TLS 1.3 and (where supported) TLS 1.2;
- large downloads, uploads, API calls, keep-alive reuse;
- WebSocket (`wss://`) to a public echo service or a controlled WSS server;
- SSH to pc1;
- QUIC/HTTP3 if a client is available;
- WireGuard if a separate tunnel can be provisioned without changing routes.

Public endpoints are chosen to overlap with the camouflage target (Cloudflare)
and with common enterprise traffic. Availability is recorded; failed requests
are not silently relabelled.

## 7. Network-condition variation

`tc netem` inside the client namespace:

| Profile | Delay | Jitter | Loss | Rate |
|---|---|---|---|---|
| `lan` | 0 | 0 | 0 | unlimited |
| `wan10` | 10 ms | 1 ms | 0 | unlimited |
| `wan30` | 30 ms | 5 ms | 0 | unlimited |
| `lossy` | 20 ms | 5 ms | 0.5% | unlimited |
| `slow` | 20 ms | 2 ms | 0 | 2 Mbit/s |

Both proxy and direct traffic use the same profile, so RTT is not a class cue.
The profile is recorded in metadata. A separate `netem`-free baseline is kept
for comparison but is not used for the primary model.

## 8. Capture and timestamps

- `tcpdump -i <iface> -s 0 -w <file> -j adapter_unsynced` where supported.
- Snaplen 0 (full packet) for TLS metadata; payload is not analysed beyond TLS
  record headers and ClientHello.
- Server capture filter: `tcp and host 192.168.1.65 and port 443` (plus control
  ports during verification).
- Client capture filter: `tcp and not port 53` inside the namespace; DNS is
  captured separately only if needed.
- NTP/chrony status is checked; per-vantage features avoid cross-host timestamp
  merging.

## 9. Flow reconstruction

A flow is a bidirectional 5-tuple with a canonical client/server orientation
from metadata. A new flow starts on SYN without ACK; a flow ends on FIN/RST or
an idle timeout (default 120 s; configurable). Flows with no SYN (capture
started late) are flagged and excluded from handshake analyses. Retransmissions
are counted but not double-counted in payload bytes.

TLS parsing walks TCP payloads in sequence order, handles records split across
segments, and extracts ClientHello fields without decryption. A ClientHello
that cannot be parsed is marked `tls_parse_error`; the flow is retained with
missingness indicators.

## 10. Feature extraction

Features are deterministic functions of the pcap and metadata. The schema is
versioned (`features-v1`). Groups:

- handshake (G1), sequence (G2), aggregates (G3), early windows (G4), context
  (G5, excluded from primary model).
- Identity fields (IPs, ports, raw SNI, capture IDs, absolute timestamps) are
  excluded and tested by a leakage unit test.
- Categorical features (ALPN class, TLS version, JA4 bucket) are encoded with
  training-fold-only mappings to avoid test leakage.

Sequences are truncated/padded to a fixed length (e.g., 64 packets) with a
mask. Time deltas are log-transformed and clipped. Sizes are capped and
quantised. The same representation feeds the CNN, Transformer and Qwen prompt.

## 11. Splits and leakage prevention

- **Session split:** all flows from a capture session are in one split.
- **Workload holdout:** at least one workload (e.g., 10 MB download) is held out
  entirely for cross-workload evaluation.
- **Fingerprint holdout:** at least one uTLS fingerprint is held out.
- **Version holdout:** if a second Xray/uTLS build is available, evaluate blind.
- **No random flow split** for primary results. A random split may be reported
  only as a leakage demonstration.
- **No identity features** in the primary model.
- **No target leakage:** labels, experiment IDs, timestamps, host names and
  config hashes are not features.

## 12. Model training protocol

- Fixed seeds; deterministic where feasible; record library versions.
- Hyperparameters selected on a validation split, never on test.
- Class weighting or threshold tuning only on training/validation.
- Baselines: logistic regression, random forest, XGBoost, LightGBM, MLP, 1D
  CNN, tiny Transformer.
- Qwen: text serialisation, head-only and LoRA where feasible; cap training
  steps by wall-clock; record failures.
- Calibration: temperature scaling or isotonic on a calibration split; report
  ECE, Brier and reliability.
- Abstention: threshold chosen on validation at a target risk; report coverage
  vs risk.

## 13. Evaluation protocol

- Per-flow and host-aggregated metrics.
- TPR at FPR = 1e-3, 1e-2, 1e-1; PR-AUC; ROC-AUC; F1; precision/recall.
- False positives per million benign flows; estimated per 1,000 endpoints/day
  using an explicit base-rate assumption.
- Bootstrap confidence intervals (1,000 resamples) where sample size permits.
- Cross-session, cross-workload, cross-fingerprint and cross-version tables.
- Latency: median/p95 per flow, flows/s, peak RSS, CPU utilisation.
- Calibration plots and confusion matrices.
- Failure taxonomy: handshake missing, short flows, CDN overlap, VPN confusion,
  high-jitter, version drift.

## 14. Reproducibility and evidence

Each experiment directory contains:

```text
experiments/<id>/
  metadata.json        # class, workload, versions, config hash, netem, hosts
  client.pcap.sha256
  server.pcap.sha256
  features.parquet
  metrics.json
  notes.md
```

The dataset manifest pins the set of experiment IDs and feature schema. Raw
pcaps are stored outside Git; hashes and derived features are committed.
Scripts and configs are versioned. A clean checkout plus the documented lab
commands must reproduce the pipeline on new traffic.

## 15. Ethics and safety

Only owned hardware and authorised endpoints are used. No third-party user
traffic is collected. Public endpoints are accessed politely with low request
rates. Captures are sanitised before publication. Blocking is disabled by
default. The proxy is LAN-only. Secrets are rotated if exposed.
