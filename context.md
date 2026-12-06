# Detecting and Controlling Xray VLESS + REALITY + XTLS Vision on a Managed Network

## Protocol architecture and what is actually on the wire

The stack in question is not one protocol but a set of layers with different responsibilities:

**TCP → REALITY-modified TLS → VLESS → XTLS Vision flow control → proxied application traffic.** Xray documents VLESS as a stateless, lightweight proxy protocol whose client authentication is based on a UUID. For ordinary VLESS, the project explicitly recommends an outer security layer unless the connection itself is trusted; in this configuration that security layer is REALITY. citeturn311637search2turn311637search3

The supplied configuration confirms that exact arrangement: the inbound is `protocol: vless`, `network: raw`, `security: reality`, clients use `flow: xtls-rprx-vision`, and the REALITY object contains the target hostname, server names, X25519-derived private key and accepted short IDs. The exported client configuration uses `security=reality`, `type=tcp`, `flow=xtls-rprx-vision`, `fp=chrome`, the server public key and a short ID. fileciteturn0file0

In this configuration, the default camouflage endpoint is `www.cloudflare.com:443`, and the client sends `www.cloudflare.com` as its configured REALITY server name. The supplied generator explicitly constructs this arrangement and marks the transport as raw TCP rather than WebSocket, HTTP/2 or QUIC. fileciteturn1file5

REALITY describes itself as a modified TLS mechanism that uses the appearance and handshake characteristics of another TLS site as camouflage. Official Xray documentation says it works over RAW, XHTTP and gRPC transports and that externally its traffic is intended to resemble ordinary web traffic. citeturn311637search0turn311637search1

A useful conceptual model is therefore:

```text
Managed endpoint
     |
     | TCP SYN/SYN-ACK/ACK
     v
Xray client
     |
     | TLS-like ClientHello
     | SNI = www.cloudflare.com
     | uTLS ≈ Chrome ClientHello
     | REALITY authentication material embedded in handshake state
     v
Network DPI / firewall
     |
     | sees normal-looking TLS handshake fields
     | sees IP addresses, port, timing, sizes, SNI unless ECH is involved
     v
Xray REALITY server
     |
     | validates REALITY authentication
     +---- valid ----> VLESS UUID → Vision → proxy traffic
     |
     +---- invalid ---> forwards connection toward configured TLS target
```

The important defensive implication is that **there is no cleartext string such as `VLESS`, `REALITY`, a UUID or a proxy command for a conventional DPI engine to match** during a correctly functioning REALITY session. The initial observable layer is intentionally TLS-shaped. This is why simple protocol-signature DPI performs poorly against it. citeturn311637search0turn603828search5

### REALITY authentication

REALITY uses an X25519 key relationship between client and server. In the Xray implementation, client-side REALITY code derives authentication material and modifies TLS-handshake state; the implementation places the short ID into part of the TLS session ID and derives an authentication key associated with the configured REALITY key material. citeturn603828search5

The short ID is a REALITY-layer admission value. The supplied configuration generates one or more short IDs and separately configures VLESS UUIDs. Its own source notes that short IDs are global REALITY gates and are **not cryptographically bound to individual VLESS UUIDs**. fileciteturn1file4

After REALITY accepts the connection, VLESS performs the second logical authentication step using the configured UUID. Thus, from a defender's perspective, there are two relevant secrets:

```text
REALITY admission
    X25519-derived authentication + shortId
                 |
                 v
VLESS service admission
              UUID
```

Possessing only the target hostname or knowing that a server is suspected of running REALITY is insufficient to complete an authenticated proxy connection. citeturn603828search0turn603828search5

### REALITY certificate behaviour and MITM resistance

REALITY's upstream documentation describes three certificate outcomes. An authenticated client expects a temporary certificate authenticated through REALITY's key material. If instead it receives the real certificate of the camouflage target—for example because the REALITY server rejected the handshake or an intermediary redirected the connection—it enters a crawler or fallback mode. An invalid certificate causes termination. citeturn603828search0

This distinction is why ordinary enterprise-style TLS interception is not automatically equivalent to successfully impersonating a REALITY server. A middlebox may possess a locally trusted enterprise CA and be able to generate a certificate that an ordinary browser accepts, but REALITY performs additional protocol-specific verification beyond ordinary Web-PKI acceptance. citeturn603828search0turn603828search5

This does **not** mean REALITY makes endpoints immune to MITM in an absolute sense. A managed endpoint where the administrator controls process execution, packet routing, kernel trust, EDR instrumentation or the proxy application's configuration can be controlled outside the REALITY cryptographic boundary. Network-only interception and endpoint control are different threat models.

## Why conventional DPI and active probing have difficulty

### TLS camouflage versus protocol-signature DPI

Classic DPI detection is strongest where a protocol exposes invariant cleartext bytes, a distinctive message sequence, a unique TLS configuration, or a parser-visible application protocol. The IETF survey of censorship techniques describes protocol identification and active probing as established techniques for identifying circumvention systems, but also notes that encrypted and deliberately camouflaged protocols increase ambiguity and therefore collateral-blocking risk. citeturn311637search6

REALITY removes the easiest category of signature by presenting a TLS-compatible outer handshake. Rather than transmitting VLESS directly over raw TCP, the VLESS traffic sits behind REALITY. The application-level bytes following successful establishment are protected by the transport-security layer. citeturn311637search0turn311637search3

That makes a rule such as:

```text
tcp port 443 + bytes 0..N == VLESS_MAGIC
```

fundamentally unavailable because VLESS intentionally has no such externally visible cleartext marker in this configuration.

### Active-probing resistance

The more significant REALITY feature from a defensive-detection perspective is its handling of unauthenticated clients. Official Xray documentation states that traffic which fails REALITY authentication is forwarded toward the configured `target` for camouflage. citeturn311637search0

The upstream REALITY project recommends selecting a real TLS 1.3-capable target and explicitly treats fallback/forwarding behaviour as part of its camouflage model. It recommends targets whose properties make the proxy's apparent network behaviour plausible. citeturn603828search0

Consequently, a scanner that sends an ordinary Chrome TLS handshake to a suspected server does not necessarily receive an obvious:

```text
400 Xray Proxy
```

or an application-specific protocol error. It can instead observe behaviour resembling a genuine TLS site.

Research on probe-resistant proxies shows why this matters. Frolov, Wampler and Wustrow demonstrated that authenticated or secret-bearing proxies can frustrate conventional probes by withholding an identifying proxy response from unauthenticated scanners, although implementation-level TCP behaviours can still sometimes make such systems distinguishable. citeturn729595search1

For a defensive enterprise tool, therefore, **"connect to every suspicious IP and see whether it speaks VLESS" is not a robust detector for REALITY.**

### uTLS and TLS fingerprint impersonation

The client in the supplied configuration requests a Chrome fingerprint. fileciteturn1file9

uTLS is explicitly designed to alter Go's TLS ClientHello so that it can imitate popular clients. Its maintainers describe it as a fork of Go's TLS implementation providing ClientHello fingerprinting resistance and browser "parroting". They also stress an important limitation: the imitation is primarily the **ClientHello**, not the complete browser networking stack. citeturn311637search4

This distinction matters greatly for defensive design.

A detector that says:

```text
JA3 == Chrome
=> allow
```

is weak, because uTLS can deliberately generate Chrome-like JA3 inputs. Conversely:

```text
JA3 == known uTLS hash
=> block
```

is also brittle because fingerprints change across uTLS and browser releases and can overlap with legitimate software. JA3 derives its fingerprint from TLS version, cipher suites, extensions, elliptic curves and point formats exposed in ClientHello. citeturn729595search6

JA4 and related fingerprint families can retain additional structure and may provide more useful telemetry than JA3 alone, but they are still observations, not cryptographic proof that a connection is a proxy. Suricata currently supports both JA3 and JA4 extraction, and Zeek has JA4 tooling available as well. citeturn603828search31turn603828search33turn603828search36

There is also empirical evidence that browser impersonation can drift from the browser it imitates. In 2026, uTLS maintainers tracked fingerprint-visible differences between its Chrome profile and contemporary Chrome, including extension differences; a separate 2026 advisory documented a GREASE/ECH-related fingerprint discrepancy affecting Chrome parrots. These are useful examples of possible detection signals, but they should be considered **version-dependent indicators rather than permanent REALITY signatures**. citeturn311637search8turn311637search9

## What a defender can still observe

Encryption removes content visibility, not metadata visibility. A network sensor can ordinarily observe the client and server IP addresses, TCP ports, TCP flags, connection lifetime, byte and packet counts, packet direction, sizes and timing. It can also parse plaintext portions of the TLS ClientHello, including legacy TLS parameters and usually SNI where conventional TLS without effective ECH is used. citeturn311637search6turn729595search6

For this exact supplied configuration, a network sensor should expect approximately:

```text
Destination IP       = actual Xray server
Destination TCP port = usually 443
SNI                  = www.cloudflare.com
TLS ClientHello       ≈ Chrome/uTLS
Application payload  = encrypted / non-inspectable
Flow duration        = potentially much longer than ordinary page fetch
Traffic destinations = hidden behind server
```

The destination **IP is not Cloudflare's IP** unless the Xray server itself happens to be hosted there. That fact creates one of the more useful—but still imperfect—defensive signals: the SNI may claim `www.cloudflare.com` while the TCP destination belongs to a VPS or unrelated hosting provider.

This gives a defender a potential **SNI–IP consistency check**:

```text
Observed:
  SNI = www.cloudflare.com
  destination IP = 203.0.113.x

DNS / CDN knowledge:
  www.cloudflare.com did not resolve to 203.0.113.x
  destination ASN is unrelated to expected service infrastructure

Result:
  anomaly score += high
```

This should be treated as anomaly detection, not absolute proof. Large CDNs use anycast, rapidly changing address pools, third-party infrastructure and complex routing; clients may use encrypted DNS unseen by the sensor; split-horizon DNS may produce legitimate differences; and sophisticated users can choose camouflage targets whose infrastructure makes the relationship less suspicious. The REALITY project's own recommendations explicitly say a target closer to the proxy IP can look more plausible. citeturn603828search0

### XTLS Vision and nested-TLS detection

Vision is particularly relevant to defenders because one generic approach to detecting TLS-based proxies is to recognise **TLS inside TLS**.

A normal HTTPS-over-TLS proxy can produce this pattern:

```text
outer TLS:
   encrypted(
       inner HTTPS TLS ClientHello
   )
```

Researchers at USENIX Security demonstrated that encapsulated TLS handshakes can create statistical fingerprints even when the inner handshake itself is encrypted, allowing protocol-agnostic identification of several obfuscated proxies using burst patterns and timing. citeturn729595search2

XTLS Vision is designed partly around avoiding unnecessary double encryption for TLS payloads. Xray's own source contains logic to detect TLS records within the proxied stream, calculate Vision padding, and switch modes when appropriate; official documentation states that for TCP with TLS/REALITY and TLS 1.3 payloads, the implementation can move to lower-level direct copying or Linux `splice`. citeturn603828search14turn603828search18turn603828search27

Therefore, a detector trained specifically on the burst signature of conventional TLS-inside-TLS tunnels may have lower recall against a correctly working Vision connection than against simpler TLS proxies. That is an **inference from Vision's design**, not proof that Vision is statistically indistinguishable from normal HTTPS. Current Xray issue reports also show that Vision's transition and padding behaviour is implementation-dependent and has changed over time. citeturn603828search7turn603828search22

### Flow-level statistical analysis

Encrypted proxy traffic can still leak behavioural structure through packet sizes, timing, burst boundaries, round trips and connection reuse.

Recent peer-reviewed work has found protocol-agnostic signals based on cross-layer timing. Xue et al. showed that proxy routing can cause transport- and application-layer RTT relationships that differ from direct connections, creating a measurable signal across multiple proxy systems. citeturn729595search0turn729595search11

NDSS research on circumvention detection similarly showed that combining per-flow classification with host-level temporal aggregation can substantially improve precision relative to treating each connection independently. Their real-world experiment used tens of millions of flows and hundreds of thousands of destinations, illustrating why destination-level historical evidence can be more useful than a single packet signature. citeturn729595search3turn729595search10

For REALITY, useful passive features for an enterprise detector would therefore include:

| Feature | Defensive value | Main limitation |
|---|---:|---|
| Destination IP reputation / ASN | High | New or residential servers evade lists |
| SNI → destination-IP consistency | High in some deployments | CDNs and encrypted DNS complicate truth |
| JA4 / ClientHello profile | Medium | uTLS deliberately imitates browsers |
| TLS-extension anomalies | Medium | Version-specific and fragile |
| Connection lifetime | Low–medium | Streaming/web apps also stay open |
| Bytes up/down ratio | Low–medium | Highly workload-dependent |
| Packet-size sequence | Medium | Changes with application and padding |
| Burst timing | Medium | Network jitter changes distributions |
| Cross-layer RTT | Potentially high | Requires good measurement position |
| Repeated destination across users | High when rare | Shared legitimate SaaS can look similar |
| Destination entropy / novelty | Medium | Newly deployed legitimate services |
| DNS/SNI history | Medium–high | DoH/DoQ may hide client resolution |
| Active-probe response | Supporting evidence | REALITY intentionally camouflages it |

No single row should normally trigger an enterprise block.

## Defensive architecture for an authorised managed network

A strong design is **multi-signal policy enforcement rather than "REALITY signature detection."**

A practical architecture is:

```text
                         ┌─────────────────────┐
                         │ Endpoint telemetry  │
                         │ EDR / DNS / process │
                         └──────────┬──────────┘
                                    │
                                    v
┌────────────┐    ┌─────────────┐  ┌───────────────────┐
│ TAP / SPAN │───>│ Zeek        │─>│                   │
│ Firewall   │    │ Suricata    │  │ Event correlation │
│ NetFlow    │───>│ Flow export │─>│ + scoring engine  │
└────────────┘    └─────────────┘  │                   │
                                   └─────────┬─────────┘
                                             │
                                 ┌───────────┴────────────┐
                                 │                        │
                                 v                        v
                         alert / investigate       policy block
                                                  only at high
                                                  confidence
```

### Network-side telemetry

**Zeek** is well suited to producing connection, TLS, DNS and certificate telemetry and can be extended with JA4 packages. **Suricata** can produce EVE JSON containing TLS metadata and JA3/JA4 fingerprints and can enforce signatures when deployed inline. citeturn603828search33turn603828search36

At minimum, retain:

```text
timestamp
device identity
source IP
destination IP
destination port
SNI
JA4 / JA3
TLS version
ALPN
bytes each direction
packet count
duration
TCP RTT estimates
DNS answers associated with device
destination ASN / cloud provider
first-seen and last-seen destination
```

The scoring engine should correlate these across time rather than deciding solely from an individual connection. The host-aggregation approach is supported by research showing substantially improved circumvention detection when evidence from multiple flows is accumulated. citeturn729595search3

A reasonable conceptual score is:

```text
score =
    SNI_IP_mismatch
  + rare_destination
  + unusual_destination_ASN
  + persistent_TLS_tunnel
  + uTLS/browser_inconsistency
  + host_temporal_pattern
  + flow_statistical_score
  + endpoint_process_evidence
```

The important principle is that the score should be calibrated on **your own legitimate network**, because base rate matters enormously. Even a classifier with superficially excellent accuracy can generate many false positives when proxy use is rare; the NDSS real-world detection study explicitly evaluated this base-rate problem over several orders of magnitude. citeturn729595search10

### DNS and SNI policy

In a managed network, controlling DNS is frequently more useful than attempting to reverse-engineer REALITY.

If all devices are required to use enterprise resolvers and unauthorised DoH/DoQ is restricted, the defender can maintain a mapping:

```text
device
  └─ queried www.cloudflare.com
       ├─ returned 104.x.x.x
       └─ returned 2606:4700::/...

5 seconds later:
device → 198.51.100.24:443
SNI = www.cloudflare.com
```

That discrepancy is materially more informative than the SNI alone.

It remains probabilistic because browser prefetching, CDN dynamics, cached DNS, VPN software, local resolvers and ECH can break direct DNS-to-flow correspondence. The IETF's censorship survey notes both the historical usefulness of SNI and the limitations introduced by encrypted-name mechanisms. citeturn311637search6

### Endpoint controls are substantially stronger

On a genuinely managed endpoint, trying to distinguish REALITY from Chrome purely from the network is often unnecessary.

Endpoint telemetry can answer questions the encrypted network cannot:

```text
Which executable opened the socket?
Who signed it?
What configuration files did it read?
Did it create a TUN interface?
Did it bind a SOCKS or HTTP proxy locally?
Did it change system proxy settings?
Did it resolve the camouflage SNI?
Did Chrome actually own the TCP connection?
```

This directly defeats the fundamental problem introduced by uTLS: a network sensor may see a Chrome-shaped ClientHello, but an EDR sensor can see that the connection was opened by `xray`, `sing-box`, an unknown Go binary, or another process rather than Chrome.

For an authorised enterprise environment, the highest-confidence control hierarchy is therefore approximately:

```text
application allowlisting / EDR
        >
authenticated egress proxy
        >
controlled DNS + firewall policy
        >
network behavioural correlation
        >
single-flow TLS fingerprint
```

This is an architectural conclusion rather than an Xray-specific protocol fact.

### Authenticated outbound proxies

Where business requirements permit it, forcing managed browsers and applications through an authenticated enterprise HTTP CONNECT or secure-web-gateway path is stronger than attempting to enumerate every circumvention protocol.

The egress firewall can then permit:

```text
managed endpoint → enterprise proxy
enterprise proxy → Internet
```

while denying arbitrary endpoint-originated TCP/443 to the Internet except approved exceptions.

Such an allowlist model is highly effective because REALITY depends on direct client TCP connectivity to its server. The trade-off is collateral restriction: applications that legitimately need direct TLS, custom certificate pinning, non-HTTP protocols or unmanaged cloud endpoints require explicit handling. The IETF survey notes that allowlist protocol filtering can be effective but risks substantial overblocking when permitted sets are too narrow. citeturn311637search6

## Active verification and lab methodology

Active probing can still be useful, but it should be used as **one source of evidence**, not as a definitive REALITY oracle.

Research on probe-resistant proxies shows that even systems deliberately designed not to reveal themselves may exhibit TCP-level differences under carefully varied probes. The 2020 NDSS study detected several probe-resistant proxy implementations through behavioural discrepancies rather than valid authentication. citeturn729595search1

A responsible enterprise lab should test a suspected REALITY server against a matched control group consisting of:

```text
REALITY server
ordinary Nginx TLS server
ordinary Apache TLS server
Cloudflare-hosted HTTPS
AWS / Azure / GCP HTTPS services
CDN endpoints
ordinary TLS forward proxies
Shadowsocks variants
Trojan
WireGuard
OpenVPN
direct Chrome HTTPS
```

Do not train against "REALITY versus nothing". That produces unrealistic classifier performance.

### Capture methodology

Collect full packet captures in the lab at both client and server-side vantage points while separately recording ground truth.

Vary:

```text
Xray version
uTLS version
Chrome fingerprint version
Linux kernel
server hosting provider
network latency
packet loss
MTU
IPv4 / IPv6
short versus long sessions
HTTP/1.1, HTTP/2 and HTTPS workloads
video streaming
bulk downloads
interactive browsing
concurrent connections
different camouflage targets
```

This matters because Xray's Vision implementation changes over time, and current upstream issues demonstrate that record-boundary handling, padding and direct-copy transitions are active implementation areas rather than frozen protocol characteristics. citeturn603828search7turn603828search20turn603828search22

For every flow, extract both conventional features and time-series features:

```text
First N packet directions
First N packet payload lengths
Inter-arrival times
TLS ClientHello fields
JA3
JA4
ALPN
SNI
TCP initial RTT
TLS handshake RTT
flow duration
total bytes up/down
burst lengths
idle periods
DNS-to-connect timing
destination ASN
destination history
```

The cross-layer RTT work indicates that timing relationships may contain protocol-agnostic proxy information, while the encapsulated-TLS work demonstrates that burst structure can expose nested sessions even without payload decryption. citeturn729595search0turn729595search2

### Evaluation metrics

Do not primarily report "accuracy". Report:

```text
TPR / recall
FPR
precision
PR-AUC
false positives per million TLS flows
false positives per 1,000 endpoints/day
time to detection
destination-level precision
host-level precision
```

The operational quantity that matters is generally something like:

> At the actual proxy prevalence on our network, how many legitimate users will be blocked for every genuine proxy user detected?

This base-rate-aware methodology follows the real-world lessons in the NDSS circumvention-detection research. citeturn729595search10

A particularly important validation rule is **cross-version testing**. A detector trained against Xray build A and uTLS fingerprint A should be evaluated blind against newer Xray and uTLS versions. Otherwise, it may merely learn one software build's implementation quirks.

## Detection strategy, limitations and proportionate blocking

The strongest practical defensive design is a tiered system.

A low-confidence event might be:

```text
Chrome-like JA4
+
long TCP/443 connection
```

which should normally do nothing.

A medium-confidence event might be:

```text
Chrome-like ClientHello
+
SNI = www.cloudflare.com
+
destination IP unrelated to observed DNS answers
+
destination in a commodity VPS ASN
+
same destination repeatedly contacted for hours
```

which merits logging or investigation.

A high-confidence event might be:

```text
all of the above
+
EDR says executable is xray/sing-box/unapproved binary
+
process opened local SOCKS/TUN interface
```

which is appropriate for automated enforcement on a managed system.

The difference is critical because many individual signals have benign explanations.

### False positives

Long-lived TLS connections occur legitimately with WebSockets, HTTP/2, gRPC, collaboration tools and cloud applications.

Cloud-provider IP addresses host vast numbers of legitimate services.

Chrome-like JA4 fingerprints are obviously common because real Chrome produces them.

SNI-to-IP mismatches can arise from DNS caching, CDNs, alternate resolution paths and enterprise network architecture.

High entropy or unusual packet sizes occur with many encrypted applications.

Cross-layer timing is affected by congestion and asymmetric routing.

For those reasons, single-signal rules are inappropriate for high-confidence blocking.

### False negatives

REALITY can also evade many proposed signals.

A server may run in an IP range plausibly associated with its camouflage target.

A client may use a newer or more accurate browser fingerprint.

Encrypted DNS may remove resolver correlation.

The operator may select a less conspicuous target than Cloudflare.

Traffic volume can resemble legitimate browser traffic.

A previously unseen server defeats reputation lists.

Vision reduces some nested-TLS artefacts by recognising encrypted TLS traffic and switching data-handling modes. citeturn603828search18turn603828search27

Therefore, **network-only perfect REALITY detection is not a realistic design objective**.

### What can be blocked reliably

If an enterprise owns and manages the endpoints, it can reliably block the *capability* required by REALITY through broad policy controls:

```text
deny arbitrary direct Internet TCP/443
require approved secure web gateway
application allowlisting
block unauthorised TUN/TAP creation
restrict unauthorised local proxies
control outbound DNS
restrict unapproved DoH/DoQ
EDR process/network correlation
```

These measures do not require recognising REALITY specifically.

If arbitrary TLS connectivity from arbitrary applications to arbitrary Internet hosts must remain permitted, the problem becomes fundamentally harder. A successful REALITY connection is intentionally constructed so that its observable outer protocol overlaps substantially with permitted TLS traffic. citeturn311637search0turn603828search0

At that point, blocking every connection that could plausibly be REALITY necessarily means blocking legitimate TLS as well. This is not unique to Xray; it is a general consequence of traffic mimicry and encrypted proxying. The IETF survey explicitly identifies collateral damage as the core limitation of aggressive protocol identification and allowlisting. citeturn311637search6

### Established facts versus detection hypotheses

**Established from upstream implementation and documentation:** REALITY uses TLS-like camouflage, authenticates clients using REALITY key material and short IDs, forwards unauthenticated traffic to the configured target, supports uTLS fingerprint selection, and can be combined with VLESS UUID authentication and XTLS Vision over raw TCP. Vision contains logic for TLS detection, padding and direct-copy/splice optimisation. citeturn603828search0turn603828search5turn603828search14turn603828search18

**Established from independent research:** encrypted and probe-resistant proxies can sometimes be identified from TCP behaviour, flow statistics, nested-session burst structure, timing relationships and host-level temporal aggregation even when payloads are unavailable. citeturn729595search1turn729595search0turn729595search2turn729595search3

**Hypotheses requiring local validation:** a particular REALITY deployment will have a stable JA4 anomaly; a specific Vision release will exhibit a reliable packet-size signature; `www.cloudflare.com` SNI paired with an unrelated VPS IP will be sufficiently precise to block automatically; or a classifier trained against current Xray builds will generalise to future releases. None of those should be treated as protocol invariants.

There are also reports from 2026 suggesting that some deployed DPI systems may have acquired REALITY-specific fingerprints, including observations collected in the circumvention research corpus concerning Iranian networks. That is useful evidence that REALITY should not be considered inherently undetectable, but it is not presently equivalent to a universally documented, stable REALITY signature and should therefore be treated as an empirical observation rather than a protocol guarantee. citeturn311637search7

The practical conclusion for an authorised managed network is that **trying to build a single "REALITY detector" is the wrong abstraction**. The more robust system is an egress-control and correlation platform that combines endpoint identity, process telemetry, DNS observations, TLS metadata, destination intelligence and flow behaviour. REALITY's camouflage is specifically effective against classifiers that look only for a recognisable proxy protocol in individual TLS connections; it is much less useful against a defender who controls the endpoint and can correlate the network connection with the process that created it.
