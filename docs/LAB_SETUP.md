# Laboratory Setup

**Status:** provisioning guide, verified against the live hosts on 2026-12-06.
Update this file with actual command output after each deployment.

## 1. Inventory

| Role | Host | Address | Hardware | OS | Notes |
|---|---|---|---|---|---|
| Controller | local | 192.168.1.x | i5-9500T, 6C/6T, 15 GiB, 327 GiB free | Ubuntu 24.04/26.04 | no passwordless sudo; no capture |
| Server | pc1 | 192.168.1.116 | HP EliteDesk 800 G3 DM, i5-7500T, 4C/4T, 15 GiB, 219 GiB free | Ubuntu 26.04.1 LTS, x86_64 | sudo via `PROXYTRACE_SUDO_PASSWORD`; idle |
| Client | pc2 | 192.168.1.65 | Raspberry Pi 5, 4x A76, 4 GiB, 49 GiB free | Debian 13, aarch64 | passwordless sudo; runs Pi-hole |

Network: `192.168.1.0/24`, 1 GbE. pc2 owns ports 53/80/443 for Pi-hole. The
laboratory client is isolated in a netns; do not stop or rebind `pihole-FTL`.

## 2. Safety rules

- The Xray server binds to the LAN address only. Do not add router port
  forwarding or UPnP rules.
- Do not modify Pi-hole, its DNS settings or its listening ports.
- Do not upgrade/reboot either node without explicit approval.
- Put secrets in `~/.config/proxytrace/` on the controller and in root-only
  files on the server; never in Git.
- Export the pc1 sudo password as `PROXYTRACE_SUDO_PASSWORD` only in the
  controller shell that runs the deployment or pilot scripts. Do not store it
  in a tracked file or command line.
- Apply `netem` only inside the client namespace, not to the physical Pi
  interface.
- Keep captures small and move them off pc2 promptly.

## 3. Software

| Component | Version | Source |
|---|---|---|
| Xray-core | v26.11.9 | GitHub release, verify SHA256/dgst |
| Python | 3.12 (controller), 3.14 (pc1) | distribution |
| tcpdump | 4.99.6 (pc1), install on pc2 | distribution |
| dpkt/scapy | pinned in `pyproject.toml` | PyPI |
| Qwen3.5-0.8B | revision pinned | Hugging Face, Apache-2.0 |

Download Xray for each architecture:

```bash
# controller (x86_64)
curl -LO https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip
sha256sum Xray-linux-64.zip
unzip -o Xray-linux-64.zip -d ~/proxytrace/bin/xray-linux-64
~/proxytrace/bin/xray-linux-64/xray version

# pc1 (x86_64) and pc2 (arm64) are copied over SSH
```

Record the SHA256 in `lab/VERSIONS.md`.

## 4. Secret generation (controller)

```bash
mkdir -p ~/.config/proxytrace
umask 077
xray uuid > ~/.config/proxytrace/uuid
xray x25519 > ~/.config/proxytrace/x25519.txt
openssl rand -hex 8 > ~/.config/proxytrace/shortid
```

`xray x25519` prints a private and public key; store both, never commit them.
The public key goes to the client; the private key stays on the server.

## 5. Server configuration (pc1)

Template in `lab/server/config.server.json` (sanitised). Replace placeholders
from the secret store. Bind to `192.168.1.116:443`.

```json
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "listen": "192.168.1.116",
    "port": 443,
    "protocol": "vless",
    "settings": {
      "clients": [{"id": "<UUID>", "flow": "xtls-rprx-vision"}],
      "decryption": "none"
    },
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {
        "show": false,
        "target": "www.cloudflare.com:443",
        "xver": 0,
        "serverNames": ["www.cloudflare.com"],
        "privateKey": "<PRIVATE_KEY>",
        "shortIds": ["<SHORT_ID>"],
        "maxTimeDiff": 60000
      }
    }
  }],
  "outbounds": [{"protocol": "freedom"}]
}
```

Run as a non-root user with `CAP_NET_BIND_SERVICE` if possible; otherwise a
systemd unit with `AmbientCapabilities=CAP_NET_BIND_SERVICE`. For the lab, a
foreground process under `nohup` is acceptable. Do not enable a public firewall
rule.

## 6. Client configuration (pc2, inside netns)

Template in `lab/client/config.client.json` (sanitised). SOCKS5 on
`127.0.0.1:1080`.

```json
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": 1080,
    "protocol": "socks",
    "settings": {"auth": "noauth", "udp": false}
  }],
  "outbounds": [{
    "protocol": "vless",
    "settings": {
      "vnext": [{
        "address": "192.168.1.116",
        "port": 443,
        "users": [{
          "id": "<UUID>",
          "flow": "xtls-rprx-vision",
          "encryption": "none"
        }]
      }]
    },
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {
        "serverName": "www.cloudflare.com",
        "fingerprint": "chrome",
        "publicKey": "<PUBLIC_KEY>",
        "shortId": "<SHORT_ID>",
        "spiderX": "/"
      }
    }
  }]
}
```

## 7. Client network namespace (pc2)

```bash
sudo ip netns add proxytrace
sudo ip link add veth-host type veth peer name veth-lab
sudo ip link set veth-lab netns proxytrace
sudo ip addr add 10.200.0.1/24 dev veth-host
sudo ip link set veth-host up
sudo ip netns exec proxytrace ip addr add 10.200.0.2/24 dev veth-lab
sudo ip netns exec proxytrace ip link set veth-lab up
sudo ip netns exec proxytrace ip link set lo up
sudo ip netns exec proxytrace ip route add default via 10.200.0.1
sudo ip netns exec proxytrace sh -c 'echo "nameserver 192.168.1.65" > /etc/resolv.conf'
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -A POSTROUTING -s 10.200.0.0/24 -o eth0 -j MASQUERADE
```

Test DNS and TLS from the namespace:

```bash
sudo ip netns exec proxytrace getent hosts www.cloudflare.com
sudo ip netns exec proxytrace curl -sS -o /dev/null -w '%{http_code}\n' https://www.cloudflare.com/
```

`netem` on the host-side veth affects namespace traffic only:

```bash
sudo tc qdisc add dev veth-host root netem delay 10ms 1ms
# change/remove:
sudo tc qdisc change dev veth-host root netem delay 30ms 5ms
sudo tc qdisc del dev veth-host root
```

## 8. Verification

1. **Authenticated proxy works:** from the namespace,
   `curl --socks5-hostname 127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace`
   returns a trace whose `ip=` is pc1's public egress, not pc2's.
2. **Direct probe fallback:** from another host,
   `openssl s_client -connect 192.168.1.116:443 -servername www.cloudflare.com`
   completes a TLS handshake with a certificate consistent with the target
   (not a self-signed Xray certificate). This is expected REALITY fallback.
3. **Capture:** both pcaps contain SYN/SYN-ACK/ACK and a ClientHello; the
   server-side flow has the client's NAT address (192.168.1.65).
4. **Pi-hole unaffected:** `dig @192.168.1.65 example.com` works before and
   after; `systemctl is-active pihole-FTL` remains `active`.
5. **No public exposure:** from an external network (not available in this lab),
   the server should be unreachable. Confirm no router port forwarding.

## 9. Capture commands

```bash
# server (pc1)
sudo tcpdump -i eno1 -s 0 -w /tmp/proxytrace-server.pcap 'tcp and host 192.168.1.65 and port 443'

# client (pc2 namespace)
sudo ip netns exec proxytrace tcpdump -i veth-lab -s 0 -w /tmp/proxytrace-client.pcap 'tcp and not port 53'
```

Run captures with `timeout` and record SHA256. Move files to the controller
with `rsync`, then delete from the nodes.

## 10. Cleanup / rollback

```bash
# stop xray client/server processes (use the recorded PIDs)
# remove netns
sudo ip netns del proxytrace
# remove NAT rule and forwarding if not otherwise needed
sudo iptables -t nat -D POSTROUTING -s 10.200.0.0/24 -o eth0 -j MASQUERADE
# remove netem
sudo tc qdisc del dev veth-host root 2>/dev/null || true
# verify Pi-hole
systemctl is-active pihole-FTL
```

Do not reboot pc2. If a change accidentally affects DNS, restore the previous
configuration immediately and document the incident.

## 11. Time synchronization

Check `timedatectl` on all hosts. Per-vantage features do not merge timestamps
across hosts, but metadata correlation assumes clocks within a few seconds. If
`System clock synchronized: no`, record it and use generous experiment windows.

## 12. Known constraints

- Local host cannot capture (no root/capability); all capture is remote.
- pc2 is a 4 GB Pi with a USB flash drive; avoid sustained write-heavy capture.
- The LAN has sub-millisecond RTT; `netem` is required for realistic timing.
- No CUDA; Qwen training is CPU-only and time-boxed.
- Public VPS reputation/SNI-IP consistency cannot be tested faithfully here.
