# Two-VM Tunnel Test Plan

This is the privileged acceptance test for M4. Do not run it until the project
owner has supplied both VM addresses and explicitly approved SSH and `sudo` use.
Create and prepare the machines first by following
[`VM_SETUP_VIRTUALBOX.md`](VM_SETUP_VIRTUALBOX.md).

## VM requirements

Prepare two Ubuntu Server 24.04 VMs with:

- 1-2 virtual CPUs
- 1-2 GB RAM
- At least 10 GB storage
- SSH reachable from the development machine
- Network reachability between the two VMs
- `/dev/net/tun`
- A dedicated SSH key available on the development machine
- A user allowed to run the required networking commands with `sudo`

Install on both VMs:

```bash
sudo apt update
sudo apt install build-essential cmake ninja-build git clang iproute2 iputils-ping
```

Check TUN support:

```bash
test -c /dev/net/tun && echo "TUN available"
```

## Planned addresses

The actual underlay addresses will be supplied by the project owner.

| Setting | VM A | VM B |
|---|---|---|
| Underlay/SSH IP | `<VM_A_IP>` | `<VM_B_IP>` |
| UDP port | `51820` | `51820` |
| TUN interface | `krypta0` | `krypta0` |
| TUN address | `10.77.0.1/30` | `10.77.0.2/30` |
| Session ID | `424242` | `424242` |
| TUN MTU | `1400` | `1400` |
| IPv6 on TUN | Disabled | Disabled |

## Source transfer without GitHub

Because project changes remain local, the committed source can be streamed over
SSH without pushing a branch:

```bash
git archive HEAD | ssh <USER>@<VM_IP> \
  'mkdir -p ~/kryptalink && tar -xf - -C ~/kryptalink'
```

The exact command will be reviewed with the project owner before execution.

## Build on each VM

```bash
cd ~/kryptalink
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DBUILD_TESTING=ON \
  -DKRYPTALINK_WARNINGS_AS_ERRORS=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

## Start and configure VM A

First terminal:

```bash
cd ~/kryptalink
sudo ./build/kryptalink tunnel \
  krypta0 51820 <VM_B_IP> 51820 424242
```

Second terminal, after `krypta0` exists:

```bash
cd ~/kryptalink
bash scripts/configure_tun.sh krypta0 10.77.0.1/30
```

## Start and configure VM B

First terminal:

```bash
cd ~/kryptalink
sudo ./build/kryptalink tunnel \
  krypta0 51820 <VM_A_IP> 51820 424242
```

Second terminal, after `krypta0` exists:

```bash
cd ~/kryptalink
bash scripts/configure_tun.sh krypta0 10.77.0.2/30
```

If a host firewall is active, allow UDP port 51820 only between the two VM
underlay addresses before testing.

## Acceptance checks

From VM A:

```bash
ping -c 10 10.77.0.2
```

From VM B:

```bash
ping -c 10 10.77.0.1
```

M4 passes when:

1. Both directions deliver all or nearly all local-LAN test pings.
2. Each runtime reports frames sent, frames received, TUN reads, and TUN writes.
3. No malformed, oversized, wrong-session, or invalid-IP drops occur.
4. `SIGTERM` or Ctrl+C stops each process cleanly.
5. `krypta0` disappears after each process exits.
6. No permanent host routes, firewall rules, or interfaces remain.

The configuration helper disables IPv6 only on `krypta0` before bringing the
interface up. This prevents Linux-generated IPv6 link-local control traffic
from appearing as invalid packets in the deliberately IPv4-only M4 runtime.

## Failure evidence

If a check fails, collect before changing configuration:

```bash
ip -brief address
ip route
ss -lunp | grep 51820 || true
```

Also preserve both KryptaLink terminal outputs. We will diagnose from these
facts rather than changing multiple network settings at once.

## Cleanup

Stop both KryptaLink processes with Ctrl+C or `SIGTERM`. The TUN interfaces are
non-persistent and should disappear automatically. Confirm with:

```bash
ip link show krypta0
```

An expected `Device "krypta0" does not exist` response confirms cleanup.
