#!/usr/bin/env bash
# Remove the client namespace and NAT state. Run as root on pc2.
set -euo pipefail

NS="${NS:-proxytrace}"
HOST_VETH="${HOST_VETH:-veth-pt-host}"

ip netns del "$NS" 2>/dev/null || true
ip link del "$HOST_VETH" 2>/dev/null || true
nft delete table ip proxytrace 2>/dev/null || true
sysctl -qw net.ipv4.ip_forward=0 || true
echo "namespace and NAT state removed; Pi-hole untouched"
