# Cross-Version Testing Plan

Status: plan. No second version has been tested yet (TODO P1.6). The current
laboratory runs Xray v26.11.9 on both nodes and is not upgraded blindly
(`docs/LAB_SETUP.md`).

## Why

A detector trained against one Xray/uTLS build may learn that build's quirks
(record boundaries, padding decisions, fingerprint presets) rather than
behaviour common to the protocol. Xray's own issue history shows Vision
padding and direct-copy transitions are active implementation areas
(FINDINGS F003).

## What to pin

For each build: Xray release tag, binary SHA-256, uTLS commit (bundled with
Xray), Go version, and the client fingerprint preset. Record them in
`docs/VERSIONS.md` (TODO P1.1) and never overwrite the old binaries.

## Laboratory layout

- Keep the current v26.11.9 server/client pair as the *reference build*.
- Add a second build on separate ports (server) and a second client binary
  path inside the same namespace, so both versions can be run without
  reinstalling anything.
- The camouflage target and SNI stay identical across builds; otherwise a
  difference could come from the target rather than the proxy.

## Data

Re-run the same workload set (small GET, HTML, API, 1 MiB/10 MiB download,
upload, slow stream, concurrent, WebSocket) with the same fingerprints and
netem profiles, N captures per cell. Label the build in the metadata
(`xray_version` already exists) and in the session id.

## Evaluation

- **Blind holdout**: train on build A, test on build B (and the reverse).
  Report the drop against the within-build fold.
- **Feature drift**: compare per-feature distributions (ClientHello length,
  record counts, early packet sizes) between builds with a two-sample test and
  an effect size; a shifted feature is a candidate version-specific signal.
- **Prompt sensitivity**: score the same flows with the same adapter and
  check whether the score distribution moves.
- **Decision**: if cross-build performance collapses, the claim stays
  "detects this build" and the paper says so. If it holds, that is evidence
  for protocol-level rather than build-level signal, still limited to two
  builds.

## Guardrails

- Never upgrade the reference build in place; keep both available.
- Do not touch Pi-hole or the host network of pc2.
- Record every command and hash; a cross-version result without the build
  hashes is not a result.
