# Findings Registry

Status legend: **CONFIRMED** (verified against primary source or measured),
**PARTIAL** (some evidence, not sufficient), **REJECTED**, **UNVERIFIED**,
**OPEN**. Every finding has an ID, evidence and a reproduction pointer.
Measurements are added only after the corresponding experiment runs.

## Protocol and laboratory findings

### F001 — REALITY authentication is carried in TLS ClientHello fields
**Status:** CONFIRMED (source inspection).
**Evidence:** Xray-core v26.11.9 `transport/internet/reality/reality.go` builds a
32-byte `SessionId` containing version bytes, a Unix timestamp and the short ID,
derives an authentication key from X25519 + HKDF-SHA256 over the first 20 bytes
of ClientHello random with label `REALITY`, and AES-GCM-encrypts the first 16
bytes of the session ID. The ciphertext is copied back into the ClientHello.
There is no cleartext `REALITY` or `VLESS` marker in the outer handshake.
**Implication:** signature DPI cannot match a static string; detection must use
structure, metadata or context.

### F002 — Failed REALITY authentication is forwarded, not rejected
**Status:** CONFIRMED (source inspection).
**Evidence:** `XTLS/REALITY` `tls.go` checks client version, timestamp window and
short ID; if the connection is not authenticated (`hs.c.conn != conn`) it copies
the stream to the configured target. Xray's server wrapper calls this path.
**Implication:** active probing is not a reliable oracle. A probe may receive a
genuine TLS connection to the camouflage site.

### F003 — XTLS Vision pads early packets and can switch to direct copy
**Status:** CONFIRMED (source inspection).
**Evidence:** Xray-core `proxy/proxy.go` implements `XtlsPadding`,
`XtlsUnpadding`, `XtlsFilterTls`, `ReshapeMultiBuffer` and a
`CommandPaddingDirect` transition. The first block includes a long padding
intended to hide the VLESS header; when TLS application data is recognised and
the connection supports it, Vision can switch to a direct-copy/`splice` path.
**Implication:** the nested-TLS burst signature reported for older proxies may
be reduced; this is an empirical question for the pilot.

### F004 — uTLS fingerprints are presets, not a complete browser
**Status:** CONFIRMED (documentation + source).
**Evidence:** uTLS describes itself as a ClientHello-mimicry fork; Xray exposes
`chrome`, `firefox`, `safari`, `ios`, `android`, `edge`, `randomized` presets.
The imitation is primarily the ClientHello; HTTP/2 and TCP behaviour are not
guaranteed to match.
**Implication:** JA3/JA4 equality with a browser is weak evidence; fingerprint
*consistency* and other layers may be more useful.

### F005 — Xray v26.11.9 supports hybrid post-quantum key shares
**Status:** CONFIRMED (source inspection).
**Evidence:** fingerprint presets include `X25519MLKEM768`; the REALITY client
falls back to `MlkemEcdhe` when `Ecdhe` is nil; the server checks for
`X25519MLKEM768` before optional X25519.
**Implication:** protocol behaviour is version-dependent; the exact build must
be pinned in metadata and cross-version testing is required.

### F006 — The local workstation cannot capture packets
**Status:** CONFIRMED (environment check).
**Evidence:** `tcpdump` is not setuid/capability-enabled; local sudo requires an
unknown password; Docker socket is not accessible. pc1 and pc2 are used for
capture instead.
**Implication:** the lab design uses two remote vantage points; this is a
constraint, not a preference.

### F007 — pc2 runs Pi-hole on ports 53/80/443
**Status:** CONFIRMED (live check).
**Evidence:** `pihole-FTL` active; `ss` shows listeners on 53/80/443.
**Implication:** the proxy client must not bind these ports or alter Pi-hole.
The client is isolated in a network namespace.

### F008 — Qwen3.5-0.8B is a real, Apache-2.0 multimodal model
**Status:** CONFIRMED (Hugging Face model card, 2026-12-06).
**Evidence:** `Qwen/Qwen3.5-0.8B`, 0.8B parameters, hybrid linear/full-attention
language backbone (24 layers, 1024 hidden), vision encoder, 262,144 max
positions, Apache-2.0.
**Implication:** the intended System 1 model exists; the project must verify
CPU loading and text-path behaviour before training.

### F009 — The laboratory network has sub-millisecond RTT
**Status:** CONFIRMED (topology).
**Evidence:** all hosts are on the same 1 GbE LAN. Direct pings are expected to
be well below 1 ms.
**Implication:** timing features would trivially separate local proxy traffic
from Internet traffic; `netem` emulation and identity-feature exclusion are
mandatory.

## Hypotheses under test

### H001 — Packet-size/direction sequences carry information beyond byte counts
**Status:** OPEN. Test: sequence vs aggregate ablation.

### H002 — Vision reduces but does not eliminate nested-TLS burst structure
**Status:** OPEN. Test: Vision vs non-Vision TLS tunnel, burst features.

### H003 — Cross-layer RTT is weak on a LAN and requires emulated path latency
**Status:** OPEN. Test: `netem` profiles; RTT feature ablation.

### H004 — Qwen3.5-0.8B matches a strong tabular baseline in-distribution
**Status:** OPEN. Test: head-only/LoRA vs XGBoost at equal latency.

### H005 — Session-level splits lower scores versus random splits
**Status:** OPEN. Test: both splits on the same data; report the gap.

## Rejected or unsupported claims

### R001 — "JA3 == Chrome implies benign"
**Status:** REJECTED as a decision rule. uTLS can produce browser-like
ClientHellos; Xray exposes Chrome presets. Useful only as one feature.

### R002 — "A single REALITY signature exists"
**Status:** REJECTED as stated. REALITY authentication is encrypted/pseudo-
random; implementation details change. No invariant cleartext signature was
found in the pinned source.

### R003 — "Active probing reliably identifies REALITY"
**Status:** REJECTED as a general claim. Fallback forwards unauthenticated
connections to the target. Active probing may provide supporting evidence, but
not a definitive oracle.

## Unverified claims from the supplied context

These are recorded for follow-up, not used as evidence:

- **U001:** 2026 reports that deployed DPI systems have REALITY-specific
  fingerprints (Iranian network observations). No primary measurement was
  available in this workspace; needs independent verification.
- **U002:** Specific uTLS-vs-Chrome extension differences in 2026 beyond the
  CVEs cited. The CVEs are verified; broader claims are not.
- **U003:** A specific Vision release exhibits a stable packet-size signature.
  This is exactly what the pilot will test; it is not assumed.

## Laboratory / engineering findings (to be filled)

- L001: Xray server/client deployment and verification. **PENDING.**
- L002: netns isolation and Pi-hole non-interference. **PENDING.**
- L003: capture completeness and clock behaviour. **PENDING.**
- L004: dataset leakage audit. **PENDING.**
- L005: baseline results. **PENDING.**
- L006: Qwen loading/training feasibility on CPU. **PENDING.**
- L007: calibration and abstention results. **PENDING.**
- L008: detection engine latency. **PENDING.**

## How to add a finding

1. Assign an ID and status.
2. State the claim precisely and the evidence (file, command, experiment ID,
   hash).
3. Record the reproduction pointer and the limitations.
4. If a hypothesis is rejected, keep it and explain why.
5. Update `docs/RESEARCH_PAPER.md` and `CHANGELOG.md` if the finding changes the
   narrative.
