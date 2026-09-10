#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 <interface> <ipv4-address/prefix>" >&2
    exit 1
fi

interface=$1
address=$2

if [[ $interface == -* ]] || [[ $address == -* ]]; then
    echo "Interface and address must not begin with '-'." >&2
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
sudo ip link set dev "$interface" mtu 1400 up

ip -brief address show dev "$interface"
