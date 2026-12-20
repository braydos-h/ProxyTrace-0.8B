# ProxyTrace: Passive Detection of Xray VLESS + REALITY + XTLS Vision with a Calibrated 0.8B System 1 Model

**Status:** working paper. Protocol analysis is based on upstream source
inspection; the pilot results in §13 are measured and every number there
traces to a committed artefact. Remaining *pending* items (cross-version,
base-rate and host-aggregation evaluation) have not yet been measured.
This document is updated as evidence arrives. It does not present proposed
methods as proven results.

**Authors:** ProxyTrace project (autonomous research agent), 2026-12-06.

---

## Abstract

REALITY is a transport-security layer for the Xray proxy ecosystem that makes a
proxy connection resemble a TLS 1.3 connection to an unrelated, real website.
It combines a TLS-shaped handshake, an X25519-based authentication exchange
hidden in ClientHello fields, and a fallback path that forwards unauthenticated
connections to a camouflage target. When paired with VLESS and XTLS Vision over
TCP, the result is an encrypted tunnel whose payload cannot be inspected by
conventional deep packet inspection (DPI) and whose outer handshake is designed
to overlap with ordinary HTTPS.

This paper studies what remains observable from a passive, authorised network
vantage point and whether those observations support reliable, calibrated
classification. We build an isolated laboratory with a real Xray REALITY server
and client, collect ground-truth traffic across workloads, client fingerprints,
network conditions and capture sessions, and evaluate three families of
detectors: classical flow-statistics models, small sequence models, and a
fine-tuned Qwen3.5-0.8B language model used as a single-forward-pass System 1
classifier. We explicitly control for laboratory artefacts (destination IP,
port, SNI identity and RTT) and use session-level splits to prevent leakage.
Evaluation emphasises false-positive rate at realistic base rates, calibration,
abstention and cross-session generalisation rather than headline accuracy.

The protocol analysis establishes which fields are visible on the wire and which
are hidden. The pilot empirical results (§13) show that the task is learnable but
that the current dataset cannot separate a strong detector from a lucky one: every
model saturates, the adapter's scores are saturated, and a depth-1 stump matches
the language model at a fraction of the cost. The repository records the exact
configurations, hashes and commands needed to reproduce them.

## 1. Introduction

Encrypted proxy systems are a moving target for network defenders. A defender
who controls a managed network may need to know whether a device is using an
unauthorised tunnel, but the traffic is encrypted and increasingly shaped to
look like something ordinary. Xray's VLESS + REALITY + XTLS Vision stack is a
representative modern design: it avoids a cleartext proxy header, borrows the
TLS handshake of a real website, and can use uTLS to imitate a browser's
ClientHello.

The defensive problem is not simply "detect REALITY". REALITY is one
configuration of a broader class of TLS-carried tunnels. A detector that keys on
one implementation detail is fragile: the implementation changes, the
fingerprint changes, and the same statistical signal may appear in legitimate
traffic. A useful research contribution is therefore a measurement of *which
observable properties carry information*, under controls that remove trivial
laboratory giveaways, plus an honest account of failure modes.

We make four contributions:

1. A source-grounded protocol analysis of VLESS + REALITY + XTLS Vision that
   separates wire-visible fields from encrypted or implementation-hidden state.
2. A reproducible, isolated laboratory and dataset design with ground-truth
   provenance, negative-traffic diversity and leakage controls.
3. A feature and modelling pipeline spanning interpretable flow statistics,
   sequence models and a Qwen3.5-0.8B System 1 classifier with calibration and
   abstention.
4. An evaluation protocol focused on operational false positives, calibration
   and cross-session/cross-version generalisation.

## 2. Background

### 2.1 TLS 1.3 on the wire

TLS 1.3 (RFC 8446) establishes a shared key with an ephemeral Diffie-Hellman
exchange. The ClientHello carries the legacy version, a random nonce, a session
ID, cipher suites, compression methods, extensions (including `server_name`,
`supported_versions`, `key_share`, `signature_algorithms` and ALPN), and
optionally a key share. The ServerHello selects parameters and contributes its
own key share. The remainder of the handshake is encrypted under handshake
keys. Application data is carried in TLS records whose content type and length
are visible, but whose plaintext is not.

A passive observer therefore sees IP addresses, TCP ports and flags, packet
sizes and timing, TLS record headers, and the cleartext ClientHello fields.
Encrypted ClientHello (ECH), where deployed, hides the inner SNI; it does not
hide packet sizes or timing.

### 2.2 VLESS

VLESS is a stateless proxy protocol in the Xray family. A client authenticates
with a UUID and asks the server to relay a destination. In the configuration
studied here, VLESS is carried inside REALITY and uses the
`xtls-rprx-vision` flow. VLESS itself has no outer magic string in this
arrangement: the first bytes on the wire belong to the TLS/REALITY layer, and
everything after the handshake is encrypted.

### 2.3 REALITY

REALITY is documented by Xray as a modified TLS mechanism that borrows the
appearance and handshake characteristics of another TLS site. The server holds
an X25519 private key; the client holds the corresponding public key and one of
the configured short IDs. In the Xray implementation, the client builds a
uTLS ClientHello, writes a 32-byte session ID containing a version, a Unix
timestamp and the short ID, derives an authentication key with X25519 and HKDF
over the first 20 bytes of ClientHello random, and encrypts the first 16 bytes
of the session ID with AES-GCM. The server repeats the derivation with its
private key, decrypts the session ID, checks the client version, the timestamp
window and the short ID, and only then treats the connection as an authenticated
REALITY session. Otherwise it forwards the byte stream to the configured
`target` (for example `www.cloudflare.com:443`), so an unauthenticated probe can
receive a genuine TLS connection to the camouflage site rather than a proxy
error.

Two consequences matter for detection. First, the authentication material is
inside fields that a normal TLS ClientHello also has (session ID and random), so
there is no cleartext "REALITY" marker. Second, a failed authentication is not a
reliable oracle: the fallback is designed to look like the target. The 2026
Xray code also supports a hybrid `X25519MLKEM768` key share and optional ML-DSA
verification; these are version-dependent details, not invariants.

### 2.4 XTLS Vision

Vision is a flow-control layer intended to avoid unnecessary double encryption
for TLS-carried payloads. In the Xray source, Vision detects TLS record
structure in the proxied stream, adds padding to the first packets (including a
long padding block intended to obscure the VLESS header), and can switch to a
direct-copy or `splice` path once it recognises application data. The switch is
controlled by commands embedded in the Vision padding protocol. This design
reduces the repeated nested-TLS burst pattern that earlier work exploited, but
it does not make the flow statistically identical to a direct HTTPS connection:
handshake sizes, timing, connection lifetime and the transition behaviour remain
observable and implementation-dependent.

### 2.5 uTLS

uTLS is a fork of Go's `crypto/tls` that gives callers low-level control over
the ClientHello so they can imitate browsers. Xray exposes named fingerprints
such as `chrome`, `firefox`, `safari`, `ios`, `android` and `edge`. The
imitation is primarily the ClientHello, not the complete browser network stack;
HTTP/2 settings, TCP behaviour, certificate validation behaviour and application
timing can still differ. uTLS itself documents that fingerprints can drift from
the browsers they imitate, and 2026 advisories (CVE-2026-27017 and
CVE-2026-26994) describe GREASE/ECH and downgrade-protection discrepancies.
These are version-dependent indicators, not a permanent REALITY signature.

## 3. Related Work

**Probe-resistant proxies.** Frolov, Wampler and Wustrow showed that proxies
designed to resist active probing can still be distinguished by TCP-level
behaviour under carefully varied probes, and that a handful of connections can
be enough with low false positives (NDSS 2020). This motivates treating active
probing as supporting evidence, not an oracle, and motivates passive feature
research.

**Encapsulated TLS handshakes.** Xue et al. demonstrated that nested TLS
handshakes produce size/direction burst patterns that remain visible after
tunnel encryption, and built similarity-based classifiers that detected several
obfuscated proxies at ISP scale (USENIX Security 2024). Vision specifically
tries to reduce this artefact, so the present work tests whether the signal
survives in a modern REALITY + Vision configuration.

**Cross-layer RTT.** Xue, Stanley, Kumar and Ensafi showed that proxy routing
creates a measurable discrepancy between transport-layer and application-layer
RTTs, and that aggregating evidence over a website visit improves detection
(NDSS 2025). This is a protocol-agnostic signal, but it requires a vantage point
with enough path diversity and careful timing; our laboratory LAN has very
small RTTs, so we treat it as a feature to be evaluated with controlled `netem`
delays rather than as a laboratory default.

**Host-level aggregation and base rates.** Wails, Sullivan, Sherr and Jansen
showed that per-flow classifiers produce unacceptable false-positive counts at
realistic circumvention base rates, and that accumulating evidence per
destination host over time can dramatically improve precision (NDSS 2024). Our
evaluation therefore reports per-flow and host-aggregated results and computes
false positives per million benign flows.

**TLS fingerprinting.** JA3 (Salesforce) and JA4/JA4+ (FoxIO) are widely used
to summarise ClientHello and related protocol metadata. They are observations,
not proof of proxying: a browser and a browser-imitating proxy can share a
fingerprint, and fingerprints change across releases. We include JA3/JA4 as
features and as an ablation group, never as a sole decision rule.

**Censorship measurement context.** RFC 9505 surveys protocol identification,
active probing and the collateral-damage trade-offs of blocking. It supports the
paper's position that single-signal blocking is inappropriate and that
encrypted-name mechanisms complicate SNI-based policy.

## 4. Encrypted Proxy Protocol Analysis

### 4.1 Stack and connection lifecycle

```text
TCP three-way handshake
  -> TLS 1.3 ClientHello (uTLS fingerprint, SNI = camouflage name)
  -> REALITY authentication material in ClientHello session ID / random
  -> ServerHello + encrypted handshake (REALITY-derived certificate)
  -> VLESS request (UUID-authenticated, destination)
  -> XTLS Vision framing and padding
  -> proxied application bytes (for example HTTPS to a destination)
```

The server may instead forward the connection to `target` if REALITY
authentication fails. The client verifies the server's temporary certificate
using REALITY key material; receiving the target's real certificate causes a
fallback/crawler path rather than a normal authenticated session.

### 4.2 Observable vs hidden

| Property | Passive visibility | Notes |
|---|---|---|
| Client/server IP, port | Visible | Destination is the proxy, not the final site |
| TCP flags, sequence, ACKs | Visible | RTT, loss, retransmission, window |
| Packet sizes and directions | Visible | Modified by Vision padding |
| Inter-arrival times | Visible | Jitter and scheduling noise |
| TLS record type/length | Visible | Content encrypted after handshake |
| ClientHello version/ciphers/extensions | Visible | uTLS can imitate a browser |
| SNI | Usually visible | ECH can hide the inner name |
| ALPN | Visible | Fingerprint-dependent |
| JA3/JA4 | Derivable | Observation, not proof |
| REALITY auth bytes | Pseudo-random | No cleartext marker |
| VLESS UUID / command | Encrypted | Not visible |
| Inner destination | Encrypted | Hidden by VLESS |
| Application payload | Encrypted | Not inspected |
| Vision padding commands | Encrypted/ambiguous | Affect sizes but not readable |

### 4.3 What this implies for detection

The visible surface is metadata. A classifier can learn:

- the shape and timing of the TLS handshake, including ClientHello length and
  record boundaries;
- packet-size and direction sequences in the first N packets and over the whole
  flow;
- burst and idle structure, including the transition from handshake to data;
- connection duration, byte ratios and concurrency patterns;
- TLS fingerprint features and their consistency with the claimed client;
- destination reputation, SNI-to-IP consistency and historical behaviour, if
  the deployment has that telemetry.

None of these is individually conclusive. The research question is which
combinations are robust after removing laboratory artefacts and how confidently
a model can abstain.

## 5. Limitations of Conventional DPI

Signature DPI assumes an invariant cleartext token or a parser-visible protocol
structure. REALITY removes both at the outer layer. Port-based classification is
useless because the proxy uses 443. SNI blocking is brittle and increasingly
blinded by ECH, CDNs and encrypted DNS. JA3/JA4 blocklists are brittle because
uTLS can imitate browsers and because fingerprints legitimately change. Active
probing is weakened by fallback to a real target and by the proxy's ability to
withhold an identifying response.

The remaining options are statistical and contextual: flow behaviour, timing,
destination history, endpoint telemetry and policy. This paper focuses on the
passive network subset and treats endpoint telemetry as out of scope for the
classifier (though it is part of the broader threat model).

## 6. Research Questions

**RQ1.** After removing destination IP, port, SNI identity and other laboratory
artefacts, do passive flow features distinguish REALITY/VLESS/Vision from
matched direct HTTPS with better-than-chance performance?

**RQ2.** Which feature groups (handshake, packet-size sequence, timing, burst,
connection-level) contribute, and how does performance change with early-window
truncation?

**RQ3.** Does Vision padding/direct-copy suppress the nested-TLS burst signature
relative to a simpler TLS tunnel?

**RQ4.** Can Qwen3.5-0.8B act as a calibrated single-pass classifier, and how
does it compare with gradient-boosted trees, a CNN and a small Transformer at
similar latency?

**RQ5.** How much do metrics degrade under cross-session, cross-workload,
cross-fingerprint and cross-version evaluation, and at realistic base rates?

## 7. Hypotheses

- **H1 (supported by prior work, to test locally):** Packet-size/direction
  sequences and handshake record boundaries carry information beyond simple
  byte counts.
- **H2:** Vision reduces but does not eliminate the burst signature; residual
  information remains in the first few hundred milliseconds and in the
  handshake-to-data transition.
- **H3:** Cross-layer RTT is informative only when the proxy-to-destination path
  is materially longer than the client-to-proxy path; on a LAN with sub-
  millisecond RTTs the signal will be weak unless emulated delays are used.
- **H4:** A small language model can match a strong tabular baseline on
  in-distribution data but will be more sensitive to distribution shift and
  prompt serialisation; calibration and abstention are essential.
- **H5:** Session-level splits will produce materially lower and more honest
  estimates than random flow splits.

Each hypothesis is recorded with its status in `docs/FINDINGS.md`. A rejected
hypothesis is a valid result.

## 8. Proposed Detection Methodology

The pipeline is:

```text
packet capture -> bidirectional flow reconstruction -> feature extraction
  -> lightweight screening -> System 1 model inference -> calibration
  -> policy / logging (shadow by default)
```

Two operating modes are planned:

1. **Offline/forensic:** parse a pcap, reconstruct flows, emit features and
   predictions with evidence.
2. **Passive live:** capture on an authorised interface, maintain flow state,
   score completed or early-window flows, and emit structured events. No
   blocking by default.

Features are computed without payload decryption. The primary model receives a
compact serialisation of flow statistics plus a short sequence of
`(direction, size, delta-time)` tokens. A separate tabular model receives
interpretable aggregates. The two are compared and may be combined.

## 9. Machine Learning Architecture

### 9.1 Baselines

- Logistic regression on standardised features (interpretable linear baseline).
- Random forest and gradient-boosted trees (XGBoost/LightGBM) on tabular
  features.
- Multilayer perceptron.
- 1D CNN over the packet-size/direction/time sequence.
- Small Transformer encoder over the same sequence.

### 9.2 Qwen3.5-0.8B System 1 model

Qwen3.5-0.8B is a real, public model (Apache-2.0) with a hybrid
linear/full-attention language backbone and a vision encoder. We use the text
path only. The model is not asked to produce chain-of-thought in production.
Inputs are a fixed-format prompt containing a compact flow card and a short
packet sequence; the output is one of `benign`, `suspected_proxy`,
`known_proxy`, `vpn`, `unknown`.

We compare:

- zero-shot / few-shot prompting with a calibrated readout;
- a linear classification head on pooled hidden states with a frozen backbone;
- LoRA fine-tuning on attention/MLP projections, subject to CPU feasibility;
- full fine-tuning only if hardware makes it practical (it does not on the
  available CPU-only machines).

Confidence is not taken from an uncalibrated softmax. We calibrate with
temperature scaling and/or isotonic regression on a held-out calibration split,
report expected calibration error and reliability diagrams, and implement an
abstention threshold that maps low-confidence or out-of-distribution inputs to
`unknown`.

### 9.3 Output schema

```json
{
  "classification": "suspected_proxy",
  "protocol": "vless_reality_xtls_vision",
  "confidence": 0.0,
  "out_of_distribution": false,
  "recommended_action": "review"
}
```

`confidence` is only reported after empirical calibration. The schema is
versioned and validated.

## 10. Experimental Methodology

The laboratory has three roles: a controller/analysis workstation, an x86_64
Xray server, and an ARM64 client on a Raspberry Pi 5. The client runs in an
isolated network namespace with `veth` and NAT so that Pi-hole and the rest of
the LAN are unaffected. `tc netem` inside the namespace provides controlled
latency, jitter and loss. Captures are taken at the client and server vantage
points with `tcpdump`; ground truth is recorded per experiment, including
software versions, configuration hashes, workload, fingerprint, network
conditions and capture hashes.

Traffic classes include REALITY/VLESS/Vision positives under several uTLS
fingerprints and workloads, and negatives covering direct HTTPS (HTTP/1.1 and
HTTP/2), downloads, API calls, long-lived TLS/WebSocket, SSH, and (if feasible)
WireGuard and QUIC/HTTP3. Negative traffic is collected from real public
endpoints as well as controlled local TLS services, and is matched where
possible on destination, size and duration.

Splits are by capture session and workload, not by random flow. A held-out
session and a held-out fingerprint/workload are used for cross-distribution
evaluation. Destination IP, port, raw SNI and capture identifiers are excluded
from the primary feature set; SNI-IP consistency is evaluated as a separate
contextual signal, not as a laboratory shortcut.

## 11. Dataset Construction

The dataset design is specified in `docs/DATASET_DESIGN.md`. In summary:

- one directory per experiment with a JSON metadata record, pcap hash and
  derived flow features;
- a manifest that pins dataset version, capture dates, host roles and config
  hashes;
- schema validation and integrity checks;
- no raw pcaps or secrets in Git; derived, sanitised features and hashes are
  committed where safe;
- explicit exclusion of unrelated users' traffic.

The pilot dataset is intentionally small and balanced for pipeline validation;
the extended dataset increases sessions, workloads and conditions. Class
imbalance is introduced deliberately in evaluation, not hidden by resampling.

## 12. Evaluation Criteria

Primary metrics: recall/TPR at fixed false-positive rates, precision, F1,
ROC-AUC, PR-AUC, false positives per million benign flows, and calibration
(ECE, Brier score, reliability). Secondary: latency per flow, flows per second,
memory, CPU utilisation, and abstention rate. We report per-flow and
host-aggregated results, confidence intervals where sample size permits, and
confusion matrices. Cross-session, cross-workload, cross-fingerprint and
cross-version evaluations are reported separately. Results at a realistic base
rate are computed explicitly; accuracy alone is not accepted.

## 13. Results

Measured on the pilot dataset (138 flows, 10 sessions) with session-level
splits. Every number below is reproduced from committed artefacts under
`experiments/`; the full tables, confound analysis and commands are in
`docs/RESULTS.md`. Test sessions contain 8-11 flows, so these are observations
about this laboratory, not deployment performance.

- **Dataset composition:** 124 labelled captures across 10 sessions, 138
  reconstructed flows: REALITY 66, HTTPS 19, uTLS 15, API 10, download 8,
  HTTP/2 3, WebSocket 3, QUIC 2, SSH 2, upload 2. Per-capture SHA-256 hashes
  and leakage checks are committed with the manifests.
- **Baseline and Qwen results:** on three held-out sessions, the LoRA adapter
  reaches ROC-AUC 1.000 and PR-AUC 1.000; the untuned base model reaches
  0.600-0.900 on the same folds and 0.615 (chance) on the calibration session.
  Conventional classifiers, including a depth-1 decision stump, also reach
  1.000 at roughly 1 000-3 000x lower latency. The language model shows no
  measurable accuracy advantage on this dataset.
- **Ablations:** restoring the timing fields (`--prompt-variant full`) leaves
  the fold-3 result unchanged and raises the TLS-benign false-positive rate on
  the calibration session from 0 % to 13.6 %; `no_timing` remains the default.
- **Calibration and abstention:** adapter scores are saturated (median margin
  15-22 nats), so the FPR-1 % threshold is degenerate and isotonic calibration
  cannot repair it. Abstention/OOD evaluation is not yet implemented.
- **Latency and resources:** one Qwen forward pass is ~3 200 ms/flow on 6 CPU
  threads versus 0.9-42 ms/flow for the tabular baselines; 80 LoRA optimiser
  steps take ~24 min and peak at ~9.4-9.7 GiB RSS.
- **Failure cases:** in four of five adapters the model learned "no TLS
  ClientHello => proxy" and flags all held-out SSH/QUIC flows; the rule is not
  stable across folds. Three confounds are recorded (SYN RTT topology, client
  mismatch in `matched-*`, shared JA4).

Cross-distribution degradation is measured only in the limited session
holdouts above; cross-version evaluation needs a second Xray build.

## 14. Limitations

- The laboratory is a LAN, not the public Internet; path RTT, congestion,
  middleboxes and CDN behaviour differ. Emulation helps but is not equivalent.
- The proxy server is on a private address. Destination-IP and SNI-IP
  consistency signals cannot be evaluated realistically without a public VPS;
  the primary model excludes them.
- The dataset is small relative to production traffic and may not cover all
  Xray/uTLS versions or workloads.
- A model trained on one implementation can learn version-specific quirks.
- Passive detection of a well-configured REALITY tunnel may be fundamentally
  limited; the system is designed to quantify that limit, not deny it.
- The Qwen model is a general-purpose VLM; using its text path for structured
  tabular input is unconventional and may underperform specialised models.
- CPU-only training limits the scale of fine-tuning and hyperparameter search.

## 15. Privacy and Deployment Considerations

The laboratory generates its own traffic on owned hardware. No third-party user
traffic is collected. Captures may still contain IP addresses and SNI; these are
sanitised or hashed before publication. Secrets (UUIDs, REALITY private keys,
short IDs) are kept outside Git and rotated if exposed.

Any deployment must be authorised, documented and proportionate. The default is
passive monitoring. Blocking is a separate policy action with a high confidence
threshold, allowlists, audit logs and rollback. The system must not be used to
target individuals or to circumvent lawful oversight. See `SECURITY.md` and
`docs/THREAT_MODEL.md`.

## 16. Conclusion

REALITY removes the easy signatures that conventional DPI relies on, but it does
not remove metadata. The research question is whether the remaining metadata
supports reliable, calibrated detection under realistic controls. This paper
specifies a reproducible laboratory and evaluation programme to answer that
question, and will report positive and negative results with equal prominence.
The ultimate deliverable is not a claim of perfect detection but an empirically
grounded map of what is observable, what is learnable, and what is not.

## 17. References

See [`REFERENCES.md`](REFERENCES.md) for the full, verified list with URLs and
access dates. Key sources include RFC 8446 (TLS 1.3), RFC 9505 (censorship
techniques survey), Xray-core and REALITY upstream source, uTLS, JA3/JA4
specifications, and the NDSS/USENIX studies discussed above.
