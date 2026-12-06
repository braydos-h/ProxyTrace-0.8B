# Threat Model and Responsible Use

## 1. Scope

This project studies passive detection of encrypted proxy traffic on an
authorised, managed network. It is not a tool for mass surveillance, censorship
evasion detection against individuals, or unauthorised interception. The
laboratory is a private LAN of owned machines.

## 2. Assets and stakeholders

| Asset | Concern |
|---|---|
| Network availability | false-positive blocking could disrupt legitimate work |
| User privacy | traffic metadata can reveal browsing behaviour |
| Credentials | UUIDs, REALITY keys, short IDs, SSH keys |
| Research integrity | fabricated or leaked results would mislead |
| Reputation | dual-use technology can be misused |

## 3. Adversaries and threats

### 3.1 Network adversary (the detector's environment)

A passive observer on an authorised tap can see IP/port, TCP headers, packet
sizes/timing, TLS record lengths and ClientHello fields. The observer cannot
decrypt payloads. The system is designed for this vantage point.

### 3.2 Proxy operator

A user or operator attempting to evade detection may:

- choose a camouflage target close to the server's infrastructure;
- use up-to-date uTLS fingerprints and ECH where available;
- pad or shape traffic;
- use CDNs, multiplexing or port 443;
- rotate servers and destinations.

The detector must not claim robustness it has not measured against these
strategies.

### 3.3 Insider/abuse

Someone with repository access could leak secrets or deploy blocking
irresponsibly. Controls: secrets outside Git, least privilege, review, shadow
mode, audit logs.

### 3.4 Supply chain

Xray binaries, Python packages and model weights are third-party artefacts.
Controls: pin versions, verify hashes/signatures where available, review
licenses, avoid untrusted model code, run in a lab.

### 3.5 Data leakage

Captures may contain SNI, IP addresses, cookies in payloads (we do not analyse
payloads, but captures still contain them). Controls: capture only lab traffic,
sanitise before publication, store raw captures outside Git, restrict access.

## 4. Non-goals

- Defeating REALITY for censorship circumvention.
- Identifying individual users or their destinations.
- Active exploitation, endpoint compromise or key extraction.
- Public exposure of the laboratory proxy.
- Automated blocking without human authorisation and measured false-positive
  rates.

## 5. Deployment controls

- Default mode: passive monitoring / shadow decisions.
- Enforcement requires explicit configuration, an allowlist, a high confidence
  threshold, rate limiting, audit logging and rollback.
- Policy decisions are attributable to a model version, feature version and
  threshold.
- No blocking of an entire destination based on a single flow; host aggregation
  is preferred.
- Legal/ethical review is required before any production deployment.

## 6. Privacy

- Collect only what is necessary: flow metadata, not payload content.
- Hash or redact IP/SNI in published artefacts.
- Retain raw captures only as long as needed; document retention.
- Do not correlate with identity systems unless explicitly authorised.
- Provide a way to audit and delete collected data.

## 7. Incident response

If a secret is committed:

1. Rotate the UUID/key/short ID immediately.
2. Remove the secret from Git history (force-push only with authorisation).
3. Re-verify the lab.
4. Record the incident in `CHANGELOG.md` without reproducing the secret.

If the proxy is accidentally exposed:

1. Stop Xray.
2. Remove any port forwarding/firewall rule.
3. Rotate credentials.
4. Check logs for unexpected connections.
5. Document.

## 8. Dual-use statement

The same measurements could be used by a censor to block circumvention. The
project mitigates this by focusing on authorised defence, publishing defensive
methodology and limitations, not releasing turnkey blocking rules, and avoiding
individual-level targeting. Readers are responsible for complying with local
law and organisational policy.
