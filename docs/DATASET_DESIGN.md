# Dataset Design

## 1. Objectives

The dataset must support:

- binary detection (`proxy` vs `benign`) and multi-class attribution;
- evaluation under session, workload, fingerprint and version shift;
- base-rate-aware false-positive analysis;
- ablation of feature groups and observation windows;
- reproducibility from raw captures and metadata.

It must not contain unrelated users' private traffic, secrets or laboratory
shortcuts that trivialise classification.

## 2. Units and identifiers

- **Experiment:** one scripted traffic episode (one workload, one class, one
  network profile), with one client-side and one server-side capture.
- **Session:** a contiguous block of experiments run under one software/network
  configuration. Sessions are the primary split unit.
- **Flow:** a bidirectional TCP 5-tuple within an experiment.
- **Dataset version:** semantic version of the manifest + feature schema.

Experiment ID format:

```text
YYYYMMDD-HHMMSS-<class>-<workload>-<fingerprint>-<netem>-<seq>
```

Example: `20261206-153012-reality-smallget-chrome-wan10-01`.

## 3. Class taxonomy

| `class` | `protocol` | Description |
|---|---|---|
| `reality` | `vless_reality_xtls_vision` | Xray VLESS + REALITY + Vision over TCP |
| `https` | `tls_https` | Direct HTTPS, HTTP/1.1 |
| `http2` | `tls_https_h2` | Direct HTTPS with HTTP/2 |
| `download` | `tls_bulk` | Large direct HTTPS transfer |
| `upload` | `tls_upload` | Direct HTTPS upload |
| `websocket` | `tls_websocket` | Long-lived WSS |
| `ssh` | `ssh` | Direct SSH |
| `vpn` | `wireguard` / `openvpn` | Separate tunnel class, if provisioned |
| `quic` | `quic_http3` | QUIC/HTTP3, if tooling permits |

The coarse target is `proxy` for `reality`, `vpn` for VPN, `benign` for the
rest, and `unknown` for out-of-distribution evaluation. A model trained only on
`reality` must not claim support for other proxy protocols.

## 4. Metadata schema (v1)

```json
{
  "schema_version": "1.0",
  "experiment_id": "20261206-153012-reality-smallget-chrome-wan10-01",
  "session_id": "20261206-pilot-a",
  "class": "reality",
  "protocol": "vless_reality_xtls_vision",
  "workload": "smallget",
  "url": "https://www.cloudflare.com/cdn-cgi/trace",
  "method": "GET",
  "client": {
    "host": "pc2",
    "role": "netns:proxytrace",
    "os": "Debian 13",
    "arch": "aarch64",
    "xray_version": "26.11.9",
    "utls_fingerprint": "chrome"
  },
  "server": {
    "host": "pc1",
    "os": "Ubuntu 26.04",
    "arch": "x86_64",
    "xray_version": "26.11.9",
    "listen": "192.168.1.116:443",
    "target": "www.cloudflare.com:443",
    "server_name": "www.cloudflare.com"
  },
  "network": {
    "profile": "wan10",
    "delay_ms": 10,
    "jitter_ms": 1,
    "loss_pct": 0.0,
    "rate_mbit": null
  },
  "capture": {
    "client_iface": "veth-lab",
    "server_iface": "eno1",
    "client_pcap_sha256": "...",
    "server_pcap_sha256": "...",
    "client_packets": 0,
    "server_packets": 0,
    "start_utc": "2026-12-06T15:30:12Z",
    "end_utc": "2026-12-06T15:30:13Z"
  },
  "config_sha256": "...",
  "secrets_removed": true,
  "operator": "proxytrace",
  "notes": ""
}
```

Rules:

- `url` may be redacted only if it is sensitive; public endpoints are kept.
- No UUIDs, private keys, short IDs, tokens or cookies in metadata.
- `config_sha256` hashes a sanitised config (secrets replaced by placeholders).
- Timestamps are UTC ISO-8601.
- Hashes are lowercase hex SHA-256.

## 5. Capture requirements

Every experiment should contain:

- a complete TCP handshake (SYN, SYN-ACK, ACK);
- a complete TLS handshake (ClientHello, ServerHello, encrypted flights);
- at least one application request/response for benign flows;
- both directions with non-zero payload where the workload implies it;
- no unrelated traffic from other experiments in the same time window.

Flows missing a handshake are flagged `handshake_complete=false`. They are
retained for aggregate features but excluded from handshake-only analyses.

## 6. Collection matrix

The pilot targets the following core cells (3 sessions where feasible):

| Class | Workloads | Fingerprints / variants | Netem |
|---|---|---|---|
| reality | smallget, api, download1m, download10m, upload1m, slowstream, concurrent, longlived | chrome, firefox, safari, ios, randomized | lan, wan10, wan30, lossy |
| https | smallget, html, api | curl/openssl | lan, wan10, wan30 |
| http2 | api, download | curl --http2 | lan, wan10 |
| download | 1m, 10m | curl | lan, wan10 |
| upload | 1m | curl | lan, wan10 |
| websocket | echo, longlived | python websockets | lan, wan30 |
| ssh | command, session | openssh | lan |

Not every combination is run; the realised matrix is recorded in the manifest.
Targets are at least 100 positive flows and 150 benign flows for the pilot,
with at least 30 flows per major negative class. Extended collection increases
sessions and adds held-out workloads/fingerprints.

## 7. Feature schema (v1)

Each flow record contains:

```json
{
  "schema_version": "features-v1",
  "experiment_id": "...",
  "flow_id": "...",
  "label": "reality",
  "split": "train",
  "handshake_complete": true,
  "tls": {
    "version": "1.3",
    "client_hello_len": 517,
    "record_lengths": [517, 1452],
    "cipher_count": 16,
    "extension_count": 15,
    "alpn": "h2",
    "sni_present": true,
    "ja3": "...",
    "ja4": "..."
  },
  "aggregates": {
    "duration_ms": 123.4,
    "packets_up": 12,
    "packets_down": 20,
    "bytes_up": 1200,
    "bytes_down": 45000,
    "pkt_len_mean_up": 100.0,
    "pkt_len_std_up": 20.0,
    "iat_mean_ms": 3.2,
    "iat_p95_ms": 12.0,
    "burst_count": 3,
    "idle_count": 1
  },
  "early": {
    "first10": {"packets_up": 4, "packets_down": 6, "bytes_up": 600, "bytes_down": 5000},
    "first1000ms": {"packets": 18, "bytes": 30000}
  },
  "sequence": [
    {"dir": "up", "size": 517, "dt_ms": 0.0},
    {"dir": "down", "size": 1452, "dt_ms": 12.1}
  ],
  "missing": []
}
```

Identity fields (source/destination IP, ports, raw SNI, absolute timestamps,
capture ID, host name) are **not** present. `sni_present` is a boolean; a hashed
SNI bucket may be used only in a separate contextual analysis.

## 8. Splits

- `train`, `val`, `calibration`, `test` assigned by `session_id`.
- `test` contains at least one session not seen in training.
- A `holdout` group contains a held-out workload and/or fingerprint.
- The manifest records the split assignment and the rule used.
- No flow-level random split is used for primary results.

## 9. Integrity and provenance

- SHA256 for every pcap; SHA256 for the manifest and feature files.
- `datasets/manifests/<version>.json` lists experiment IDs, counts, splits,
  schema versions, creation time and tool versions.
- `scripts/validate_dataset.py` enforces schema, hash presence, class balance
  warnings, duplicate flow detection and leakage checks.
- Experiments that fail validation are quarantined, not silently dropped.

## 10. Storage and publication

- Raw pcaps: `evidence/pcaps/<session>/` on the controller, gitignored.
- Derived features: `datasets/features/<version>/` (Parquet/JSONL), committed
  if small and sanitised.
- Model weights: `models/<name>/<version>/` with a manifest; large weights are
  stored in an artifact registry or Git LFS, not plain Git.
- Published artefacts: hashes, metadata, feature schema, metrics, figures and
  reproduction commands. Raw pcaps may be published only after sanitisation and
  authorisation.

## 11. Privacy and ethics

The dataset contains only traffic generated by the authors on owned hardware.
Public endpoints are accessed with low-rate, non-abusive requests. DNS queries
and SNI can reveal browsing behaviour; these are sanitised before publication.
No attempt is made to identify third parties. Secrets are removed and rotated if
exposed.

## 12. Known limitations

- LAN topology and private server address; no public VPS reputation context.
- Limited client diversity (one Pi, one namespace, scripted workloads).
- No real browser process; uTLS fingerprints come from Xray, not Chrome.
- QUIC/VPN coverage depends on tooling and may be partial.
- Small sample size in the pilot; results are preliminary.
