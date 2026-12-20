# Feature Hypotheses

Every candidate feature, the observable it comes from, what it would imply,
and its current status. Status is `tested` only when a committed result speaks
to it; `implemented` means the feature is computed but has not been evaluated
against a controlled alternative.

Legend: **confirmed** = measured or source-verified; **confounded** = measured
but explained by something other than proxy behaviour.

| # | Observable | Feature(s) | Hypothesis | Status / evidence |
|---|---|---|---|---|
| H1 | TCP handshake timing | `tcp_syn_rtt_ms` | The proxy hop adds a round trip | **Confounded** in this lab: 0.63 ms proxied vs 20-300 ms direct because the server is on the same LAN (FINDINGS L004). Excluded from the prompt and baselines. |
| H2 | TLS ClientHello shape | `tls_client_hello_len`, cipher/extension counts, `ja3`, `ja4` | uTLS imitates a browser but may drift | REALITY shares a JA4 with the uTLS client in this setup (L006), so JA4 alone cannot separate them. Cross-version drift is untested. |
| H3 | Packet-size sequence | `sequence`, `size_up/down` stats, bursts | Vision padding changes the early size pattern versus plain HTTPS | Implemented and used by every model. Test sessions saturate, so the specific contribution is not isolated. |
| H4 | Early window | first 10/20/50 packets, first 250/1000/3000 ms | The first few packets carry most of the signal | Implemented and included in records; early-window evaluation (P6.7) is open. |
| H5 | Inter-arrival timing | `iat_ms` stats, per-packet `dt_ms` | Nested encryption changes burst timing | Ablation: restoring timing did not improve fold 3 and worsened TLS-benign FPR from 0 % to 13.6 % (RESULTS §4.4). Not useful as configured. |
| H6 | Flow volume | packets, bytes, up/down ratios, duration | Proxy tunnels are longer and more asymmetric | Used by all models. In `matched-chrome` `bytes_up` alone separates the classes, but the clients differ (L005), so this is a client effect, not a proxy effect. |
| H7 | TCP options | MSS, window scale, window, SACK, timestamps | Client or middlebox stacks differ | Computed; no controlled evaluation yet. |
| H8 | Direction changes / burst structure | `direction_changes`, `bursts` | Request/response structure differs from streaming | Computed; no controlled evaluation yet. |
| H9 | Record-layer structure | record count/max, ServerHello fields, ALPN | Proxy record framing differs from origin servers | Computed; no controlled evaluation yet. |
| H10 | Connection reuse | packets after first response, long-lived flows | Tunnels multiplex many requests | Only partially observable in the pilot (long-lived workloads exist); no dedicated test. |
| H11 | Destination identity | IP, ASN, SNI-IP consistency, destination history | Strongest enterprise signal per `context.md` | **Deliberately excluded**: no public VPS and no realistic DNS context in this lab. Documented as a limitation. |
| H12 | Cross-layer RTT | transport RTT vs TLS handshake RTT | Proxy routing changes their relationship | Idea from the literature; not implemented. |

## Rules for adding a feature

1. It must be derivable from passive, unencrypted metadata. No decryption, no
   keys, no endpoint compromise.
2. It must not encode identity (IP, port, raw SNI, fingerprint hash) unless
   the experiment is explicitly about identity, and then it is reported
   separately.
3. It gets a row here, a config flag, and a test before any result is quoted.
4. A feature that separates the classes in one session is not evidence until
   it survives a session-level holdout and a client-matched comparison.
