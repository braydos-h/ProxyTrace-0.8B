# Protocol Trace: TCP -> REALITY -> VLESS -> XTLS Vision

Source-cited trace of one proxied connection, from the pinned implementations:

- Xray-core **v26.11.9**, commit `676eaf6`
  (`git clone --depth 1 --branch v26.11.9 https://github.com/XTLS/Xray-core`)
- REALITY module **`github.com/xtls/reality@4bb46b2afd8b`** (pinned in
  `go.mod`), commit `4bb46b2`

This is source inspection, not a packet capture. Line numbers are for those
commits.

## 1. TCP connection

Ordinary three-way handshake between client and the REALITY server. The
client's SYN carries its MSS, window scale, SACK-permitted and timestamp
options; the server's SYN-ACK carries its own. Nothing proxy-specific is
visible. Fully observable to a passive sensor: addresses, ports, options,
RTT.

## 2. ClientHello construction (uTLS)

The client builds a browser-shaped ClientHello from a uTLS fingerprint preset
(`transport/internet/reality/reality.go:155-163`). Observable cleartext
fields: legacy version, random, session-ID length, cipher suites, compression,
extensions (SNI, ALPN, supported versions, key share groups, signature
algorithms, ...). The chosen fingerprint determines their values and order.

## 3. REALITY client authentication

Inside `transport/internet/reality/reality.go:164-200`:

1. The 32-byte TLS session ID is overwritten
   (`hello.SessionId = make([]byte, 32)`, line 166):
   - `[0:3]` Xray version x/y/z, `[3]` reserved (lines 168-171),
   - `[4:8]` Unix timestamp, big endian (line 172),
   - `[8:16]` the configured short ID, 8 bytes (line 173).
2. ECDH is performed between the ClientHello key share and the server's
   X25519 public key. `X25519MLKEM768` is preferred when the fingerprint
   offers it, with classic X25519 as fallback (lines 180-189).
3. `AuthKey = HKDF-SHA256(sharedSecret, salt=hello.Random[:20], info="REALITY", 32)`
   (line 191).
4. AES-GCM seals `SessionId[:16]` with `AuthKey`, nonce
   `hello.Random[20:]`, additional data = the whole ClientHello
   (line 198), and the ciphertext is copied back into the ClientHello
   (line 199).

The short ID and timestamp are therefore **encrypted inside a field that
looks like an ordinary session ID**. There is no cleartext marker.

## 4. REALITY server side

In the REALITY module (`tls.go:225-299`):

1. The server reads the key share, rejecting a ClientHello without
   `X25519MLKEM768` before optional X25519 (lines 228-236).
2. Same ECDH and HKDF derivation (lines 245-248), then AES-GCM open of the
   session ID with the same nonce and AAD (line 260).
3. It checks client version range, timestamp window and short-ID membership
   (lines 274-276). If all pass, `hs.c.conn = conn` (line 277).
4. If authentication fails, the server **forwards the connection to the
   configured target** and relays bytes both ways (lines 285-299). This is the
   fallback that defeats active probing: the prober gets a genuine TLS
   conversation with the camouflage site.

## 5. VLESS request header

After the TLS handshake, the VLESS request is written inside the encrypted
stream (`proxy/vless/encoding/encoding.go:30-60`):

```
version (1) | UUID (16) | addons length (1) | addons | command (1) | address+port
```

None of it is visible on the wire: it is inside TLS application data.

## 6. XTLS Vision

In `proxy/proxy.go`:

- The first uplink block is padded to hide the VLESS header
  (`XtlsPadding(..., CommandPaddingContinue, ..., longPadding=true)`,
  line 363).
- Padding commands are `0x00` continue, `0x01` end, `0x02` direct
  (lines 56-58).
- `XtlsFilterTls` (line 624) recognises TLS records in the proxied stream.
  When the inner payload is TLS 1.3 application data, Vision can switch to
  direct copy / `splice` (line 377), reducing double encryption.
- `XtlsUnpadding` (line 540) strips the padding on the receiving side.

An observer sees outer TLS records whose lengths are partly padding-driven
and whose count depends on whether the inner stream was recognised as TLS.

## 7. Observable vs hidden fields

| Field | Visible passively? | Where | ProxyTrace feature |
|---|---|---|---|
| IPs, ports, ASN | yes | IP/TCP headers | intentionally excluded |
| TCP options, window, MSS, wscale, RTT | yes | TCP headers | `tcp_*` |
| Packet sizes, directions, timing | yes | all packets | `size_*`, `sequence`, `iat_ms`, `bursts` |
| Total bytes, duration, packet count | yes | flow | `bytes_up/down`, `duration_ms`, `packets` |
| TLS record lengths/counts | yes | TLS records | `tls_record_*`, `server_record_*` |
| ClientHello length, cipher/extension counts, ALPN, SNI length | yes | ClientHello cleartext | `tls_client_hello_len`, `tls_*` |
| JA3 / JA4 | yes | ClientHello cleartext | `tls_ja3`, `tls_ja4` |
| Session ID value | yes (random-looking) | ClientHello | only length used |
| Short ID, client version, timestamp | **no** | AES-GCM sealed in session ID | - |
| VLESS UUID, command, destination | **no** | inside TLS | - |
| Inner application payload and its TLS | **no** | inside TLS (Vision may bypass double encryption) | - |
| REALITY fallback decision | only behaviourally | target certificate | - |

## 8. Implications for detection

- Signature matching has nothing to match (FINDINGS F001).
- Active probing is not an oracle (F002, and section 4 above).
- What remains is shape: ClientHello statistics, record framing, packet
  sizes and timing. Whether Vision's direct-copy path suppresses the
  nested-TLS burst signature is an empirical question (F003); the pilot's
  models saturate, so it is not yet answered (`docs/RESULTS.md`).

## 9. Caveats

- These are implementation details of specific commits. REALITY and Vision
  changes are active (F003); any derived feature must be re-validated against
  a second build (`docs/CROSS_VERSION.md`).
- No payload is decrypted here. The trace explains what is on the wire, not
  how to break it.
