#!/usr/bin/env bash
# Create the isolated client network namespace on pc2.
# Run as root on pc2. Does not modify Pi-hole or the physical interface's qdisc.
set -euo pipefail

NS="${NS:-proxytrace}"
HOST_VETH="${HOST_VETH:-veth-pt-host}"
NS_VETH="${NS_VETH:-veth-pt-lab}"
HOST_CIDR="${HOST_CIDR:-10.200.0.1/24}"
NS_CIDR="${NS_CIDR:-10.200.0.2/24}"
UPLINK="${UPLINK:-eth0}"
DNS="${DNS:-192.168.1.65}"

cleanup() {
  ip netns del "$NS" 2>/dev/null || true
  ip link del "$HOST_VETH" 2>/dev/null || true
  nft delete table ip proxytrace 2>/dev/null || true
}

cleanup

ip netns add "$NS"
ip link add "$HOST_VETH" type veth peer name "$NS_VETH"
ip link set "$NS_VETH" netns "$NS"
ip addr add "$HOST_CIDR" dev "$HOST_VETH"
ip link set "$HOST_VETH" up
ip netns exec "$NS" ip addr add "$NS_CIDR" dev "$NS_VETH"
ip netns exec "$NS" ip link set "$NS_VETH" up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip route add default via 10.200.0.1
ip netns exec "$NS" sh -c "printf 'nameserver %s\n' '$DNS' > /etc/resolv.conf"
ip netns exec "$NS" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 || true

sysctl -qw net.ipv4.ip_forward=1
nft add table ip proxytrace
nft 'add chain ip proxytrace postrouting { type nat hook postrouting priority srcnat; policy accept; }'
nft add rule ip proxytrace postrouting ip saddr 10.200.0.0/24 oifname "$UPLINK" masquerade

echo "namespace $NS ready: $(ip netns exec "$NS" ip -4 addr show "$NS_VETH" | grep -o '10.200.0.2/24')"
echo "DNS: $DNS; uplink: $UPLINK"
