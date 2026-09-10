# M4 Two-VM Acceptance Record

**Date:** 2026-09-10

**Milestone branch:** `milestone/m4-cleartext-tunnel`

**Accepted implementation checkpoint:** `9179e93f024a`

This record preserves the environment, actions, intermediate findings, fixes,
and final evidence for the privileged M4 cleartext-tunnel acceptance test. No
source was pushed to GitHub. Committed local source archives were transferred
directly over SSH.

## Authorization and secret handling

The project owner explicitly approved SSH access, local-source transfer, builds,
tests, documented `sudo` operations for TUN and interface configuration,
bidirectional ICMP and UDP port 51820 tests, process shutdown, and cleanup.

A dedicated Ed25519 key was used. Its private key and passphrase were never
shared. An initially passphrase-protected key was deliberately replaced with a
dedicated passphrase-free lab key. The first public-key replacement command
reported a nested-quoting error from `sed`, but the new public-key append
succeeded; subsequent `PasswordAuthentication=no` connections proved key-only
access to both VMs.

## Environment

| Setting | VM A | VM B |
|---|---|---|
| Hostname | `krypta-a` | `krypta-b` |
| Original VM B hostname | Not applicable | `kryppta-b`, corrected before final acceptance |
| SSH user | `user` | `userb` |
| Underlay address | `192.168.56.101/24` | `192.168.56.102/24` |
| TUN address | `10.77.0.1/30` | `10.77.0.2/30` |
| Operating system | Ubuntu 24.04 | Ubuntu 24.04 |
| Kernel | `6.8.0-138-generic` | `6.8.0-138-generic` |
| GCC | 13.3.0 | 13.3.0 |
| Clang | 18.1.3 | 18.1.3 |
| UDP port | 51820 | 51820 |
| Session ID | 424242 | 424242 |
| TUN MTU | 1400 | 1400 |

Both VMs had clean VirtualBox snapshots, NAT adapters for package access,
host-only adapters for the test underlay, active SSH services, `/dev/net/tun`,
CMake, Ninja, Git, GCC, Clang, `ip`, and `ping`.

## Source transfer and builds

The source was packaged from local Git commits and copied to new per-checkpoint
directories over SCP. The final retained source directories are:

- VM A: `/home/user/kryptalink-m4-9179e93f024a`
- VM B: `/home/userb/kryptalink-m4-9179e93f024a`

Checkpoint `9179e93f024a` passed on both VMs:

- shell syntax validation for `scripts/configure_tun.sh`;
- strict C++20 GCC build with warnings as errors;
- all four GCC CTest groups;
- strict C++20 Clang build with warnings as errors; and
- all four Clang CTest groups.

The four groups were system primitives, VPN frames, UDP transport, and tunnel
runtime. Every run reported 100% passing tests.

## Findings and corrections during acceptance

### IPv6 link-local traffic on an IPv4-only milestone

The first privileged run used checkpoint `73adbc333914`. Linux automatically
assigned an IPv6 link-local address when `krypta0` was brought up. The strict
IPv4-only tunnel correctly classified the resulting IPv6 control packets as
unsupported-version input. IPv4 forwarding still passed 10/10 pings in both
directions with zero loss.

The interface helper was changed to disable IPv6 only on `krypta0` before
bringing it up. This prevents irrelevant IPv6 control traffic without changing
host-wide IPv6 configuration. The change was committed at `e7149300c3c9`.

### Windows archive line endings

The first archive of `e7149300c3c9` delivered the shell helper with CRLF line
endings even though the Git blob and WSL checkout appeared correct. Both VMs'
`bash -n` checks rejected that archived helper before build or privileged use.

A repository `.gitattributes` rule now forces `*.sh` files to LF. The actual
Windows-generated archive was extracted and piped to `bash -n` before transfer,
then validated again on both VMs. This produced final checkpoint
`9179e93f024a`.

The failed and superseded source directories were removed from both VMs. The
final accepted source directory was retained for reproducibility.

## Final live-tunnel evidence

Before traffic generation:

- VM A had only `10.77.0.1/30` on `krypta0`.
- VM B had only `10.77.0.2/30` on `krypta0`.
- `/proc/sys/net/ipv6/conf/krypta0/disable_ipv6` was `1` on both VMs.
- Each process ran as root from the final GCC build.
- Connected UDP state showed `192.168.56.101:51820` paired with
  `192.168.56.102:51820` in both directions.
- Fresh runtime logs contained no drop diagnostics.

The two ten-packet tests ran concurrently:

| Direction | Sent | Received | Loss | RTT min/avg/max/mdev |
|---|---:|---:|---:|---|
| VM A `10.77.0.1` to VM B `10.77.0.2` | 10 | 10 | 0% | `1.750/2.446/3.012/0.415 ms` |
| VM B `10.77.0.2` to VM A `10.77.0.1` | 10 | 10 | 0% | `1.665/2.645/4.061/0.639 ms` |

Each peer's graceful-shutdown counters were identical:

```text
tun-read=20 frames-sent=20 frames-received=20 tun-written=20 dropped-tun=0 dropped-peer=0
```

Twenty packets per peer is expected: each simultaneous ten-packet ping causes
that peer to forward ten locally generated echo packets and ten reply packets.

## Shutdown and cleanup evidence

Both processes received `SIGTERM` and exited normally. On both VMs:

- the recorded process ID no longer existed;
- `krypta0` no longer existed;
- no connected UDP port 51820 session remained;
- the temporary TUN addresses and interface-scoped IPv6 setting disappeared
  with the non-persistent interface; and
- obsolete pre-fix source directories were removed.

The final checkpoint source directory remains intentionally available on each
VM. Root-owned logs under `/run/kryptalink-m4` preserve the shutdown evidence
until explicitly removed or until the VM reboots; `/run` is volatile and does
not represent a persistent route, interface, firewall rule, or service.

## Acceptance decision

M4 passed. Real IPv4 traffic crossed both TUN interfaces through the framed UDP
transport in both directions, with zero packet loss and zero runtime drops. The
processes stopped cleanly and all privileged networking state disappeared.

Payloads remain cleartext and unauthenticated by design. M5 must establish
authenticated secure sessions before the data plane is encrypted in M6.
