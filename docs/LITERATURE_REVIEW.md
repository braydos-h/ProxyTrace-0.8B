# Literature Review

This review is intentionally limited to sources that could be verified at the
time of writing. Each entry states what is established, what is uncertain, and
how it informs this project. Full URLs are in [`REFERENCES.md`](REFERENCES.md).
The supplied `context.md` was treated as a starting point, not as evidence.

## 1. Censorship and protocol identification

**RFC 9505, "A Survey of Worldwide Censorship Techniques" (IRTF, 2023).**
A primary reference for protocol identification, active probing, SNI filtering
and the collateral-damage trade-off of allowlists. It establishes that
protocol identification is an established censorship technique and that
encrypted/obfuscated traffic increases ambiguity. It does not provide a REALITY
detector; it provides context and vocabulary.

**Frolov, Wampler, Wustrow, "Detecting Probe-resistant Proxies" (NDSS 2020).**
Shows that five probe-resistant proxy implementations leak TCP-level behaviour
under active probing, enabling identification with few connections and low false
positives. Key implication: active probing is useful supporting evidence but not
an oracle; passive features and implementation behaviour matter.

**Xue et al., "Fingerprinting Obfuscated Proxy Traffic with Encapsulated TLS
Handshakes" (USENIX Security 2024).** Demonstrates that nested TLS handshakes
create size/direction burst patterns visible after encryption; similarity
classifiers detect several obfuscated proxies at ISP scale. The paper notes that
multiplexing and padding reduce but do not eliminate burst/round-trip signals.
This is the direct prior for our Vision analysis: Vision is designed to reduce
this artefact, so the question is empirical.

**Xue, Stanley, Kumar, Ensafi, "The Discriminative Power of Cross-layer RTTs in
Fingerprinting Proxy Traffic" (NDSS 2025).** Establishes a protocol-agnostic
signal from the mismatch between transport- and application-layer RTTs, with
sequential hypothesis testing and host-level aggregation. It reports that
per-flow detection is limited (~20%) and visit-level aggregation improves it
(~70%+). Implication: our LAN lab must emulate path latency; cross-layer RTT is
a contextual feature, not a default.

**Wails, Sullivan, Sherr, Jansen, "On Precisely Detecting Censorship
Circumvention in Real-World Networks" (NDSS 2024).** Uses 60M+ real flows and
shows that per-flow classifiers have unacceptable precision at realistic base
rates; host-level temporal aggregation and a few dozen flows can dramatically
improve precision. This directly shapes our evaluation: session splits,
base-rate analysis, false positives per million, and host aggregation.

**JA3 (Salesforce) and JA4/JA4+ (FoxIO).** Fingerprinting standards for TLS and
related protocols. JA3 hashes TLS version, cipher suites, extensions, curves and
point formats. JA4 adds readable transport/version/SNI/ALPN structure and
separate hashes for ciphers and extensions+signature algorithms. They are
observations, not proof; uTLS can imitate browsers and fingerprints drift. We
use them as features and ablation groups.

## 2. Xray and REALITY

**Xray-core (XTLS/Xray-core), MPL-2.0, v26.11.9.** The implementation defines
the actual wire behaviour. Relevant source:

- `transport/internet/reality/reality.go`: client authentication construction,
  session ID layout, X25519/HKDF/AES-GCM, certificate verification, fallback.
- `proxy/proxy.go`: Vision padding/unpadding, TLS record filtering, direct-copy
  transition.
- `transport/internet/tls/tls.go`: fingerprint presets and lookup.

**REALITY (XTLS/REALITY), 2026.** The server-side handshake code shows the
X25519/HKDF/AES-GCM authentication check, version/time/short-ID validation and
forwarding to the target when validation fails. It is a modified TLS stack, not
a separate cleartext protocol.

**Xray documentation / examples.** Official docs describe VLESS, REALITY and
XTLS Vision configuration, the target/serverNames/privateKey/shortIds fields,
and the `xtls-rprx-vision` flow. They are configuration references, not
independent measurements.

**uTLS (refraction-networking/utls).** A Go `crypto/tls` fork for ClientHello
mimicry. It documents that the imitation is primarily the ClientHello, and that
fingerprints can drift. 2026 advisories CVE-2026-27017 (GREASE/ECH cipher-suite
mismatch) and CVE-2026-26994 (TLS 1.3 downgrade protection) are concrete
examples of version-dependent fingerprint differences. These support using
fingerprint features cautiously.

## 3. TLS and traffic analysis

**RFC 8446 (TLS 1.3).** Defines the handshake, record layer, encrypted
extensions and ClientHello fields. Essential for distinguishing what is visible
(record type/length, ClientHello) from what is encrypted.

**RFC 9293 (TCP).** Defines the transport behaviour used for RTT, flags,
retransmission and flow reconstruction.

**RFC 9000 (QUIC).** Relevant to HTTP/3 negatives; QUIC encrypts more of the
handshake and uses UDP, so it is a separate class and not merged into TLS/TCP
analysis.

**Encrypted ClientHello (ECH).** Hides the inner SNI but not packet sizes or
timing. The project records SNI presence, not a claim that SNI is always
visible.

## 4. Gaps and unresolved questions

1. **No public, reproducible REALITY + Vision dataset.** Most papers study
   Shadowsocks, VMess, Tor pluggable transports or generic TLS tunnels. We must
   collect our own.
2. **Vision's effect is under-measured.** Prior nested-TLS work predates or does
   not isolate Vision. Whether Vision's padding/direct-copy removes the burst
   signal is an open empirical question.
3. **Fingerprint drift is real but not a stable signature.** CVEs and uTLS
   changes show discrepancies, but a detector keyed to them will age quickly.
4. **Base rates dominate.** Laboratory AUCs do not translate to operational
   precision. Host-level aggregation and contextual signals are likely
   necessary.
5. **Public-VPS reputation and SNI-IP consistency** cannot be faithfully tested
   on a private LAN; this is a limitation to state, not a result to fake.
6. **LLM calibration for structured network features** is underexplored. Most
   LLM work is text classification; using a 0.8B VLM's text path on flow cards
   is a novel but risky baseline.

## 5. What this project adds

- A source-grounded, version-pinned analysis of the REALITY/Vision wire format.
- A controlled lab with matched benign traffic, network emulation and
  session-level splits.
- An honest comparison of tabular, sequence and LLM classifiers, including
  calibration, abstention, latency and failure modes.
- A reproducible dataset/feature/manifest pipeline and a passive detection
  engine with shadow-mode policy.

## 6. What this project does not establish

- That REALITY is detectable in general.
- That a model trained here generalises to other operators, versions or
  networks.
- That any single feature is a REALITY signature.
- That blocking is appropriate without a deployment-specific false-positive
  study.
