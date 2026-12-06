# References

All sources were accessed on **2026-12-06** unless stated. URLs and versions are
recorded so claims can be re-checked. Licenses apply to the upstream artefacts,
not to this repository.

## Standards and specifications

1. **RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3.**
   E. Rescorla. IETF, August 2018. https://www.rfc-editor.org/rfc/rfc8446
   Used for: TLS 1.3 handshake, record layer, ClientHello/ServerHello fields,
   encrypted extensions, SNI.

2. **RFC 9293 — Transmission Control Protocol (TCP).** W. Eddy, Ed. IETF,
   August 2022. https://www.rfc-editor.org/rfc/rfc9293
   Used for: TCP state, flags, RTT, retransmission and flow reconstruction.

3. **RFC 9000 — QUIC: A UDP-Based Multiplexed and Secure Transport.**
   J. Iyengar, M. Thomson, Eds. IETF, May 2021.
   https://www.rfc-editor.org/rfc/rfc9000
   Used for: QUIC/HTTP3 negative class and why it is analysed separately.

4. **RFC 9505 — A Survey of Worldwide Censorship Techniques.** J. L. Hall,
   M. D. Aaron, et al. IRTF, November 2023.
   https://www.rfc-editor.org/rfc/rfc9505
   Used for: protocol identification, active probing, SNI, collateral damage.

## Xray, REALITY and uTLS

5. **XTLS/Xray-core**, v26.11.9 (2026-11-09), MPL-2.0.
   https://github.com/XTLS/Xray-core
   Source inspected:
   - `transport/internet/reality/reality.go`
   - `transport/internet/tls/tls.go`
   - `proxy/proxy.go`
   - `infra/conf/transport_internet.go`
   Used for: REALITY client authentication, session ID layout, X25519/HKDF/
   AES-GCM, certificate verification, fallback, Vision padding and TLS
   filtering, fingerprint presets.

6. **XTLS/REALITY**, MPL-2.0. https://github.com/XTLS/REALITY
   Source inspected: `tls.go`, `handshake_server_tls13.go`, `common.go`.
   Used for: server-side authentication checks (version, time, short ID),
   target forwarding.

7. **Xray documentation / examples.** https://xtls.github.io/ and
   https://github.com/XTLS/Xray-examples
   Used for: VLESS, REALITY and XTLS Vision configuration fields and the
   `xtls-rprx-vision` flow. Configuration reference, not independent evidence.

8. **uTLS**, refraction-networking/utls, BSD-3-Clause.
   https://github.com/refraction-networking/utls
   Used for: ClientHello mimicry, fingerprint presets, documented limitations.

9. **CVE-2026-27017 / GHSA-7m29-f4hw-g2vx.** uTLS GREASE/ECH cipher-suite
   fingerprint mismatch. Fixed in uTLS 1.8.1.
   https://github.com/advisories/GHSA-7m29-f4hw-g2vx
   Used for: version-dependent fingerprint drift, not as a permanent signature.

10. **CVE-2026-26994.** uTLS TLS 1.3 downgrade-protection discrepancy
    (versions <= 1.6.7).
    https://www.cve.org/CVERecord?id=CVE-2026-26994
    Used for: implementation-version caveats.

## Fingerprinting

11. **JA3 — TLS Client Fingerprinting.** Salesforce, BSD-3-Clause.
    https://github.com/salesforce/ja3
    Used for: JA3 feature definition (TLS version, ciphers, extensions, curves,
    point formats; MD5 digest).

12. **JA4 / JA4+ — Network Fingerprinting Standards.** FoxIO-LLC.
    https://github.com/FoxIO-LLC/ja4
    Used for: JA4 structure (transport, version, SNI, cipher/extension counts,
    ALPN; sorted-cipher and extension+signature hashes), JA4S/JA4T context.

## Research papers

13. **S. Frolov, J. Wampler, E. Wustrow. "Detecting Probe-resistant Proxies."**
    NDSS 2020. https://www.ndss-symposium.org/ndss-paper/detecting-probe-resistant-proxies/
    PDF: https://www.ndss-symposium.org/wp-content/uploads/2020/02/23087-paper.pdf
    Used for: TCP-level behaviour of probe-resistant proxies; active probing
    limitations.

14. **D. Xue et al. "Fingerprinting Obfuscated Proxy Traffic with Encapsulated
    TLS Handshakes."** USENIX Security 2024.
    https://www.usenix.org/conference/usenixsecurity24/presentation/xue-fingerprinting
    PDF: https://www.usenix.org/system/files/usenixsecurity24-xue-fingerprinting.pdf
    Used for: nested-TLS burst fingerprints, padding/multiplexing limitations.

15. **D. Xue, R. Stanley, P. Kumar, R. Ensafi. "The Discriminative Power of
    Cross-layer RTTs in Fingerprinting Proxy Traffic."** NDSS 2025.
    https://www.ndss-symposium.org/ndss-paper/the-discriminative-power-of-cross-layer-rtts-in-fingerprinting-proxy-traffic/
    PDF: https://www.ndss-symposium.org/wp-content/uploads/2025-966-paper.pdf
    Used for: cross-layer RTT signal, sequential hypothesis testing, host
    aggregation, LAN-lab caveat.

16. **R. Wails, G. A. Sullivan, M. Sherr, R. Jansen. "On Precisely Detecting
    Censorship Circumvention in Real-World Networks."** NDSS 2024.
    https://www.ndss-symposium.org/ndss-paper/on-precisely-detecting-censorship-circumvention-in-real-world-networks/
    PDF: https://www.ndss-symposium.org/wp-content/uploads/2024-394-paper.pdf
    DOI: 10.14722/ndss.2024.23394
    Used for: base-rate problem, host-level aggregation, 60M+ flow study.

## Models and libraries

17. **Qwen3.5-0.8B.** Qwen team, Apache-2.0.
    https://huggingface.co/Qwen/Qwen3.5-0.8B
    Model card: 0.8B parameters, hybrid Gated DeltaNet/full-attention language
    backbone, 24 layers, 1024 hidden size, 262,144 max positions, vision
    encoder, text and multimodal use. Model revision pinned at download time.

18. **AnyJev.** Nokia Applied Research, Apache-2.0.
    https://github.com/nokia-applied-research/AnyJev
    Technical report: arXiv:2610.00831.
    Used (if adopted) for: typed-decision readout and calibrated probabilities.
    AnyJev is a separate project; its results are not ours.

19. **scikit-learn, XGBoost, LightGBM, PyTorch, Transformers, dpkt, tcpdump.**
    Pinned in `pyproject.toml` and `lab/VERSIONS.md`. Used for standard
    implementations; no claim of authorship.

## Supplied context (not treated as evidence)

20. **`context.md`** — project brief supplied with the workspace. It contains
    useful hypotheses and some 2026 observations (including claimed REALITY
    DPI fingerprints and uTLS drift). Claims that could not be independently
    verified are marked in `docs/FINDINGS.md` as unverified and are not used as
    experimental evidence.

## Verification notes

- The NDSS 2025 paper's canonical PDF is `2025-966-paper.pdf`; an alternate
  upload (`3A-f0966-xue.pdf.pdf`) also exists.
- The Xray release used here is v26.11.9. REALITY authentication details were
  read from the pinned source, not from secondary blog posts.
- Qwen3.5-0.8B's model card describes a multimodal model; this project uses the
  text path and records any loading/tokenisation limitations.
