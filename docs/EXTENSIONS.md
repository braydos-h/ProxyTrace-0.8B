# Extension Notes

These are directions, not results. Nothing here is claimed to work; each item
says what would generalise and what would have to be re-validated.

## Adding another proxy implementation

Candidates: Trojan, Shadowsocks (AEAD), VMess, Hysteria 2, TUIC.

What generalises unchanged:

- the passive pcap -> flows -> metadata features pipeline
  (`src/proxytrace/flows`, `features/extract.py`), because it never parses
  proxy payloads;
- session-level splits, leakage checks, calibration and bootstrap metrics
  (`training/common.py`);
- the shadow policy engine (`src/proxytrace/policy/engine.py`).

What must change:

- the workload runner and ground-truth labels (a new class per implementation);
- the prompt label set, currently binary (`benign`, `proxy`);
- evaluation: a detector trained on one implementation may learn that
  implementation's quirks. Cross-implementation holdout becomes mandatory
  before any general claim.

## Adding a VPN class

The pilot has no VPN traffic. A WireGuard or OpenVPN capture would add a
multi-class task. The current evidence does not support a claim that VPN and
TLS-proxy traffic are distinguishable from metadata alone.

## QUIC-based proxies

QUIC proxies (Hysteria 2, TUIC) have no TCP handshake, so TCP-option and
TLS-over-TCP features do not apply. The pcap reader already keeps UDP flows;
feature extraction would need QUIC Initial parsing (version, ALPN, packet-size
patterns). The existing non-TLS shortcut finding (`docs/RESULTS.md` §5.1) is a
warning: a binary model trained on TLS-shaped proxies treats all QUIC as proxy
when it has never seen benign QUIC.

## Endpoint evidence

`context.md` argues that endpoint telemetry (process identity, TUN interfaces,
local SOCKS listeners) is stronger than network-only detection. A future
fusion stage could combine the flow score from this project with endpoint
events in the policy engine; the engine's allowlist and audit format were
designed to accept extra fields without breaking the schema.

## Cross-version testing

A second Xray/uTLS build is the cheapest way to test whether the learned
signal is protocol behaviour or one build's quirk. `TODO.md` P1.6 tracks it;
do not upgrade the laboratory blindly (`docs/LAB_SETUP.md`).

## Deployment scale

The base-rate section of `docs/RESULTS.md` (§10) shows why per-flow scores at
real prevalences are not actionable alone. Any extension should report
precision at prevalence and false positives per million flows, not accuracy.
