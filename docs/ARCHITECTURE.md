# Architecture

**Status:** design plus verified laboratory constraints. Implementation is in
`src/proxytrace/`; laboratory scripts are in `lab/`.

## 1. Goals

- Reproducible, isolated collection of labelled encrypted-proxy and benign
  traffic.
- Passive feature extraction that never decrypts payloads.
- A modular classifier pipeline with classical, neural and LLM baselines.
- Calibrated confidence and abstention, not raw softmax.
- Separation of classification from enforcement; passive by default.
- Extensibility to other protocols without unsupported claims.

## 2. Laboratory topology (as built)

```text
                       192.168.1.0/24, 1 GbE
  +-------------------------+          +-----------------------------+
  | pc1 192.168.1.116       |          | pc2 192.168.1.65            |
  | HP EliteDesk 800 G3 DM  |          | Raspberry Pi 5, 4 GB        |
  | i5-7500T, 4C/4T, 15 GiB |          | 4x Cortex-A76, 4 GiB        |
  | Ubuntu 26.04, x86_64    |          | Debian 13, aarch64          |
  |                         |          |                             |
  | Xray server :443        |<--TCP--->| netns "proxytrace"          |
  | REALITY target          |  TLS1.3  |   veth 10.200.0.2/24        |
  | tcpdump eno1            |          |   Xray client :1080 SOCKS   |
  | nginx/openssl controls  |          |   tcpdump veth              |
  +-------------------------+          |   workloads (curl, python)  |
             ^                         +-----------------------------+
             |                                | NAT to eth0
             |                                v
  +----------+--------------------------------+-----------------+
  | local workstation 192.168.1.x (controller)                 |
  | i5-9500T, 6C/6T, 15 GiB, Ubuntu 24.04/26.04, no root       |
  | orchestration, pcap analysis, features, training, engine    |
  +-------------------------------------------------------------+
```

The local host cannot run `tcpdump` (no `CAP_NET_RAW`, no passwordless sudo),
so capture is performed on pc1 (server side, root via documented sudo) and
inside the pc2 network namespace (client side, passwordless sudo). This is a
constraint-driven decision, not a preference.

Pi-hole runs on pc2 and owns ports 53/80/443. The laboratory client is isolated
in a network namespace with its own veth and NAT rules; it does not stop,
reconfigure or upgrade Pi-hole. Namespace DNS points at the LAN resolver;
capture filters exclude port 53 from the dataset.

## 3. Component architecture

```text
                 +----------------------+
  pcap / live -> | capture              |  tcpdump wrapper, metadata, hashing
                 +----------+-----------+
                            |
                 +----------v-----------+
                 | flows                |  canonical 5-tuple, TCP state, TLS
                 |                      |  record parsing, ClientHello/JA3/JA4
                 +----------+-----------+
                            |
                 +----------v-----------+
                 | features             |  tabular aggregates + sequences +
                 |                      |  early windows + schema validation
                 +----------+-----------+
                            |
          +-----------------+------------------+
          |                                    |
+---------v----------+              +----------v-----------+
| screening          |              | system1 (Qwen 0.8B)  |
| (GBM/CNN/linear)   |              | prompt/head/LoRA     |
+---------+----------+              +----------+-----------+
          |                                    |
          +-----------------+------------------+
                            |
                 +----------v-----------+
                 | calibration          |  temperature/isotonic, OOD, abstain
                 +----------+-----------+
                            |
                 +----------v-----------+
                 | policy               |  shadow/log/block adapters,
                 |                      |  allowlist, thresholds, audit
                 +----------+-----------+
                            |
                 +----------v-----------+
                 | events / reports     |  JSONL, metrics, evidence
                 +----------------------+
```

### 3.1 Capture layer

- `tcpdump -i <iface> -s 0 -w <file> '<filter>'` with a per-experiment filter.
- Metadata: experiment ID, class, workload, fingerprint, netem profile, host
  roles, Xray version, config SHA256, pcap SHA256, start/end UTC, operator.
- Two vantage points are stored separately. Timestamps are never merged across
  hosts; features are computed per vantage and joined only by 5-tuple + time
  window from the same host.

### 3.2 Flow layer

- Parse Ethernet/IPv4/IPv6/TCP with `dpkt`.
- Canonicalise direction by client/server role using the experiment metadata,
  not by ephemeral port heuristics alone.
- Track SYN/SYN-ACK/ACK, FIN/RST, retransmissions, payload lengths, TCP options,
  initial window and RTT estimate.
- Parse TLS records and ClientHello without decryption; extract version,
  ciphers, extensions, curves, point formats, ALPN, SNI presence/hash, JA3 and
  JA4.
- Emit one record per bidirectional flow with a packet sequence.

### 3.3 Feature layer

Feature groups:

- **G1 handshake:** ClientHello length, record sizes, cipher/extension counts,
  ALPN class, TLS version, JA3/JA4 hashed buckets, server flight sizes.
- **G2 sequence:** first N `(direction, payload_length, delta_time)` tokens;
  quantised sizes and log-time bins.
- **G3 aggregates:** duration, packets/bytes up/down, ratios, mean/std/quantiles
  of sizes and inter-arrival times, burst counts/lengths, idle periods, flag
  counts.
- **G4 early window:** same as G3 for the first 10/20/50 packets and first
  250/1000/3000 ms.
- **G5 context (evaluated separately):** SNI-IP consistency, ASN, destination
  history. Not in the primary model because the lab cannot represent them
  faithfully.

Identity features (IP, port, raw SNI, capture ID, timestamp, host name) are
explicitly excluded from the primary feature vector. A leakage test asserts
this.

### 3.4 Model layer

- Tabular: logistic regression, random forest, XGBoost, LightGBM, MLP.
- Sequence: 1D CNN, small Transformer encoder.
- System 1: Qwen3.5-0.8B text path; head-only, LoRA, or prompt/readout.
- Fusion: optional stacking of tabular probability + sequence probability;
  Qwen compared at equal latency.

### 3.5 Calibration and policy

- Calibration split distinct from train/test; temperature scaling for neural
  models, isotonic for tree/linear where appropriate.
- ECE, Brier, reliability diagram; abstention threshold selected on validation
  at a target risk.
- OOD score from feature-space distance and/or predictive entropy; high OOD ->
  `unknown`.
- Policy engine: `monitor` (log only), `shadow` (would-block decision logged),
  `enforce` (explicit opt-in, allowlist, rate limit, audit, rollback).
- Enforcement adapters are interfaces, not hard-coded firewall changes.

## 4. Data and artifact flow

```text
pc2 netns --pcap--> local experiments/<id>/client.pcap
pc1       --pcap--> local experiments/<id>/server.pcap
local     --features--> datasets/features/<version>/*.parquet
local     --train--> models/<name>/<version>/{config,weights,metrics}
local     --eval--> reports/<experiment>/{metrics.json,figures}
```

Raw pcaps are kept outside Git under `evidence/pcaps/` (gitignored) and are
referenced by SHA256 in manifests. Derived features and metrics are small enough
to commit. Secrets live in `~/.config/proxytrace/` on the controller, never in
the repository.

## 5. Key architectural decisions

| ID | Decision | Rationale | Revisit if |
|---|---|---|---|
| A1 | pc1 server, pc2 netns client | local host lacks capture privileges; netns protects Pi-hole | local root/capture becomes available |
| A2 | Exclude IP/port/SNI identity from primary model | lab artefacts; non-generalising | public-VPS lab is available |
| A3 | Session-level splits | prevents leakage from workload/time | dataset has enough independent sessions |
| A4 | Qwen text path, not vision | input is structured metadata | image-like flow representations are tested |
| A5 | Shadow mode default | false-positive and ethical risk | calibrated FPR demonstrated on target network |
| A6 | Two-vantage captures | server and client views differ; enables cross-check | single vantage is sufficient and documented |

## 6. Failure handling

- Capture failure: experiment marked failed, no partial labels.
- Proxy failure: verify with `curl` before capture; abort on mismatch.
- Clock skew: NTP check; per-vantage features avoid cross-host merge.
- Missing TLS ClientHello: flow excluded from handshake features, retained for
  aggregate features with a missingness indicator.
- Corrupt pcap: hash mismatch -> quarantine.
- Model/feature version mismatch: refuse to score; log schema version.

## 7. Extensibility

New protocols are added as new dataset classes, feature notes and evaluation
configs. A protocol is only claimed as supported after its own experiment and
results. The classifier interface is protocol-agnostic; the label space is
versioned.
