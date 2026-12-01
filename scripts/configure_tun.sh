#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
    echo "Usage: $0 <interface> <ipv4-address/prefix> [1400|1384]" >&2
    exit 1
fi

interface=$1
address=$2
mtu=${3:-1400}

if [[ $interface == -* ]] || [[ $address == -* ]]; then
    echo "Interface and address must not begin with '-'." >&2
    exit 1
fi

if [[ $mtu != 1400 && $mtu != 1384 ]]; then
    echo "MTU must be 1400 for cleartext or 1384 for the secure tunnel." >&2
    exit 1
fi

if ! ip link show dev "$interface" >/dev/null 2>&1; then
    echo "Interface '$interface' does not exist. Start KryptaLink first." >&2
    exit 1
fi

# M4 accepts IPv4 payloads only. Disable IPv6 before bringing the link up so
# Linux does not generate link-local IPv6 control packets that the runtime must
# classify and drop as unsupported traffic.
sudo sysctl -q -w "net.ipv6.conf.${interface}.disable_ipv6=1"
sudo ip address replace "$address" dev "$interface"
sudo ip link set dev "$interface" mtu "$mtu" up

ip -brief address show dev "$interface"
