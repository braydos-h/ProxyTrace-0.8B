# Active-Probe Experiment Design

Status: design only. Nothing here has been executed. Active probing is
optional, secondary evidence; the passive classifier never depends on it.

## Question

Given a suspected REALITY endpoint, does active probing produce evidence that
distinguishes it from a matched control TLS server, without sending any
credential or attempting authentication?

## Authorisation and ethics (must be settled first)

- Only hosts on the owned laboratory LAN, or a server whose owner has given
  written authorisation. Never a third-party address.
- Probes are ordinary TLS connections with standard parameters, at a low rate
  (≤1 per second), with a recorded start/stop and no retries that could look
  like an attack.
- No fuzzing, no malformed-record floods, no attempts to guess keys, UUIDs or
  short IDs, no exploitation of the proxy or its fallback target.
- Results are stored with the same sanitisation rules as captures.
- If a probe could plausibly disturb a production service, it is not run.

## Controls (matched set)

The same probe procedure runs against:

| Control | Why |
|---|---|
| REALITY server (lab) | the positive |
| Nginx/Apache TLS server | ordinary TLS origin |
| Cloudflare-hosted HTTPS | CDN behaviour |
| A TLS forward proxy | a different proxy shape |
| Direct Chrome HTTPS | the "no server" baseline |

## Procedure

1. For each host, open a fresh TCP connection and send a standard TLS 1.3
   ClientHello with SNI equal to the camouflage name (for controls, their own
   name).
2. Record: TCP handshake timing, ServerHello presence and fields, certificate
   chain (issuer, subject, validity, key type), ALPN, close behaviour
   (FIN/RST/timeout), bytes before close, and whether the connection is
   forwarded to a different endpoint (observed via certificate identity).
3. Repeat N ≥ 30 times across at least two source ports and two times of day to
   separate stable differences from noise.
4. Compare distributions, not single observations; report overlap, not just
   medians.

## Outcomes and interpretation

- REALITY's unauthenticated path forwards to the camouflage target
  (FINDINGS F002), so the expected result is a *genuine* certificate for the
  target, indistinguishable from the CDN control by certificate alone.
- Any difference would be in TCP-level behaviour (handshake shape, close
  behaviour), consistent with the probe-resistant-proxy literature. Such a
  difference is supporting evidence, never proof.
- A negative result is the likely and useful outcome: it would document that
  active probing is not an oracle for REALITY, which is already the working
  assumption of this project.

## Deliverables

- a recorded probe log per host (JSONL, sanitised);
- a table of per-host distributions with overlap statistics;
- a FINDINGS entry for every stable difference, marked PARTIAL at most;
- an explicit statement of what the experiment cannot conclude.
