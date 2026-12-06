# KryptaLink Cleartext Tunnel

This document describes the M4 cleartext IPv4 tunnel. It connects a Linux TUN
packet device to the M3 UDP transport through the M2 frame protocol. It exists
to prove packet capture, framing, transport, reconstruction, and routing before
cryptography is introduced.

**M4 traffic is not secure. Do not use this tunnel for sensitive data.**

## Data path

```text
Linux route
   |
   v
TUN interface
   |
   v
IPv4 structural validation
   |
   v
Data frame: session ID + sequence + IP packet
   |
   v
connected UDP peer
   |
   v
frame/session/IPv4 validation
   |
   v
remote TUN interface
   |
   v
remote Linux network stack
```

## Packet-device boundary

`PacketDevice` is the small interface required by the forwarding loop: a
pollable descriptor plus packet-preserving read and write operations.
`TunDevice` is the production Linux implementation. Tests use an unprivileged
Unix datagram socket pair that preserves the same one-read/one-packet behavior.

This separation lets the forwarding state machine run under GCC, Clang, and
sanitizers without requiring root or creating a host network interface.

## Outbound path

When TUN becomes readable, the runtime:

1. Reads one complete packet into a 65,535-byte buffer.
2. Rejects packets larger than the M2 1400-byte payload limit.
3. Checks the IPv4 version, header length, and exact total length.
4. Creates a `Data` frame with the configured nonzero session ID.
5. Assigns a sequence starting at 1 and increasing for each outbound packet.
6. Sends the frame through the connected UDP transport.

The TUN MTU is configured to 1400 for the VM test, so ordinary kernel-generated
packets should already fit. The larger read buffer prevents silent truncation if
the interface is misconfigured.

Because M4 accepts IPv4 payloads only, `scripts/configure_tun.sh` disables IPv6
on the individual TUN interface before bringing it up. Otherwise Linux assigns
an IPv6 link-local address and generates IPv6 control packets, which the strict
IPv4 validator correctly rejects but which add irrelevant drop diagnostics to
an IPv4-only acceptance run. This setting is interface-scoped and disappears
with the non-persistent TUN device.

## Inbound path

When UDP becomes readable, the runtime:

1. Uses the M3 transport to reject truncated or malformed datagrams.
2. Accepts only M2 `Data` frames.
3. Requires the configured session ID.
4. Structurally validates the IPv4 payload.
5. Writes the complete packet into TUN.

Session matching at M4 is routing context, not authentication. Sequence values
are generated but replay and ordering enforcement belong to the encrypted data
plane in M6.

## Polling and shutdown

One `poll()` loop watches both the TUN and UDP descriptors with a 100-millisecond
bound. `SIGINT`, `SIGTERM`, explicit stop requests, and test predicates are
observed between polls. Descriptor errors are fatal; invalid traffic is counted,
dropped, and optionally reported without stopping the tunnel.

## CLI

```text
kryptalink tunnel <tun-name> <local-port> <peer-ip> <peer-port> <session-id>
```

Example:

```bash
sudo ./build/kryptalink tunnel krypta0 51820 192.0.2.20 51820 424242
```

KryptaLink creates the TUN interface but deliberately does not alter host
addresses or routes. In a second terminal, configure it with:

```bash
bash scripts/configure_tun.sh krypta0 10.77.0.1/30
```

The interface disappears automatically when the non-persistent TUN descriptor
closes.

## Encrypted tunnel (M6)

Build with `-DKRYPTALINK_BUILD_DATA_PLANE=ON`. The secure command uses the
specified local underlay IPv4 address for both sockets. Both peers use
the same control port, data port, and nonzero session ID. The control
and data ports must differ.

```text
kryptalink secure-tunnel <initiator|responder> <tun-name> <local-ip> <peer-ip> <control-port> <data-port> <session-id> <ca.pem> <cert.pem> <key.pem> <peer-pin>
```

Provision each peer with its own certificate and private key, the lab CA
certificate, and the other peer's certificate SHA-256 fingerprint as 64
hexadecimal digits. Use the M5 certificate format described in the
[development log](DEVELOPMENT_LOG.md#m5---authenticated-secure-sessions).
Keep private keys local to their owners. Start the responder first, then
start the initiator within the ten-second handshake deadline. Both
processes need permission to create TUN devices.

After each process prints `Secure tunnel authenticated`, configure that
interface with its own tunnel address. For example, use `10.77.0.1/30` on
one peer and `10.77.0.2/30` on the other.

```bash
bash scripts/configure_tun.sh krypta0 10.77.0.1/30 1384
```

The runtime authenticates each datagram and checks for replay before
validating the recovered IPv4 packet and writing it to TUN. An incoming
cleartext frame, altered tag, or duplicate encrypted frame is dropped.
An unsuccessful handshake prevents TUN creation. Restart both peers to
conduct a fresh handshake and rotate keys.

The protected path is covered by an unprivileged packet-device fixture and
real loopback UDP. The M6 namespace acceptance test uses two real TUN devices
and verifies bidirectional IPv4 delivery, rejected records, and cleanup.
See the [M6 development log](DEVELOPMENT_LOG.md#m6---encrypted-data-plane).

## Peer configuration (M7)

The secure build accepts a config file with one `key=value` pair per line.
Each field is required once. Blank lines and full-line `#` comments are
allowed. Paths for the CA, certificate, and key are relative to the config
file directory unless absolute. Use a dedicated config and credentials on each
peer. Keep the private key readable only by its owner.

```ini
role=initiator
tun_name=krypta0
local_ip=192.168.56.101
peer_ip=192.168.56.102
control_port=51821
data_port=51820
session_id=6
ca=certs/ca.pem
certificate=certs/krypta-a.pem
private_key=certs/krypta-a.key
peer_pin=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
```

Replace the example pin with the expected peer's certificate fingerprint.
On the responder, reverse the IP values, set `role=responder`, and use its
own certificate and key and the initiator's pin.

```bash
./build/kryptalink check-config peer.conf
sudo ./build/kryptalink secure-tunnel --config peer.conf
```

`check-config` validates settings without opening sockets, reading credential
files, or creating TUN. A successful startup also requires valid, matching
credentials and a reachable peer. Configure TUN addresses and MTU after
startup using the interface helper above.

### Structured diagnostics

Append `--json` after the config filename to emit one JSON object per
line. Startup and shutdown events go to stdout. Packet drops and fatal
errors go to stderr. Use `2>&1` to collect both streams.

```bash
sudo ./build/kryptalink secure-tunnel --config peer.conf --json
```

Event names are `tunnel_authenticated`, `packet_dropped`, `tunnel_stopped`,
and `tunnel_failed`. Drop events have a stable `reason` field. The shutdown
event includes forwarding, drop, and interrupted-poll counters. Session IDs
are decimal strings to preserve the full 64-bit value in JSON consumers.

### Setup and teardown

1. Keep both peer configurations and private keys in directories accessible
   only to their owners. Use mode `0600` for private keys. Validate the
   configuration as your normal user and use absolute paths when invoking
   the binary from a service or another working directory.
2. Start the responder and then the initiator in separate foreground
   terminals. The process that creates TUN needs networking privileges in
   its namespace. Use a dedicated lab namespace where possible. The
   repository test uses temporary namespaces and grants no persistent
   capabilities to the binary. Avoid applying persistent file capabilities
   to shared or user-writable executables.
3. After both peers report authentication, configure each TUN address with
   the helper above. The example uses a connected /30 route and MTU 1384.
   Verify traffic through the tunnel IPs and inspect the drop counters.
4. Stop each foreground process with Ctrl+C or send SIGTERM to that
   process. Inspect the final counters. Verify that `ip link show dev
   krypta0` reports the interface is gone and that neither configured UDP
   port appears in `ss -uan`. The process owns the non-persistent interface
   and its sockets, so they close with it.

### Packaged least-privilege operation (M7)

The secure build installs the binary, a network helper, a systemd template,
and examples. Use the default `/usr/local` install prefix: the unit refers to
that location. Requirements are Python 3, iproute2, systemd, OpenSSL 3 runtime
libraries, and `/dev/net/tun`. For a different prefix, adjust both executable
paths in the installed unit before use. Installation never starts a service,
creates an account, installs credentials, or changes networking automatically.

```bash
cmake -S . -B build -DKRYPTALINK_BUILD_DATA_PLANE=ON
cmake --build build --parallel
sudo cmake --install build
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin kryptalink
sudo install -d -o root -g kryptalink -m 0750 /etc/kryptalink/krypta0
sudo install -o root -g root -m 0644 /usr/local/share/kryptalink/examples/network.env.example /etc/kryptalink/krypta0/network.env
sudo install -o root -g kryptalink -m 0640 /usr/local/share/kryptalink/examples/peer.conf.example /etc/kryptalink/krypta0/peer.conf
```

Skip account creation if that dedicated account already exists. Edit both files
as administrator. The service instance (`krypta0`), `tun_name`, and helper
interface must agree. Set the local tunnel address/prefix in `network.env`;
only `TUN_ADDRESS` belongs there. This root-owned file controls privileged
setup, so never grant the service user write access to it or its directory.
Install each peer's CA, certificate, and private key beside `peer.conf` under
the names configured there, owned by `kryptalink:kryptalink`, with mode `0600`
for the private key. Do not install the CA signing key. Only the dedicated
service user and root should be able to read that private key. Use root-owned,
non-user-writable installed binaries and helper files.

```bash
sudo -u kryptalink /usr/local/bin/kryptalink check-config /etc/kryptalink/krypta0/peer.conf
sudo systemctl daemon-reload
sudo systemctl start kryptalink@krypta0
sudo journalctl -u kryptalink@krypta0 -o cat
```

Start the responder before the initiator, within the handshake deadline.
`check-config` checks syntax; startup checks the credentials and handshake.
The service's privileged preparation command creates a persistent TUN owned
by `kryptalink`, marks it, disables IPv6 on that interface, sets MTU 1384, and
adds the configured address and its connected route. It refuses existing
interfaces. The forwarding process then attaches as the service user with
empty capability sets and `NoNewPrivileges`; it has no `CAP_NET_ADMIN`, needs
no file capabilities, and cannot create arbitrary interfaces. Ownership of a
persistent TUN lets that user attach to it without networking capabilities.
The helper grants no forwarding, NAT, firewall, or default-route changes.
All instances share the dedicated service account; separate trust domains
require separate accounts and adapted units.

```bash
sudo systemctl stop kryptalink@krypta0
ip link show dev krypta0  # expected: no such interface
ss -uan                   # verify the configured UDP ports are absent
```

systemd stops the process before its privileged cleanup command removes the
marked TUN and connected route. Cleanup also runs after a failed start and is
idempotent when the interface is absent. It refuses unrelated interfaces.
Persistent devices survive a process crash, so always use service stop/cleanup;
closing the descriptor alone does not remove this packaged interface. If a
machine loses power the kernel removes it; no persistent host network config
is written. Diagnose startup failures with the journal and restart both peers
to establish fresh session keys. Automatic restart is deliberately disabled.

For a foreground deployment, run the helper as administrator, start the binary
as the named owner, then stop the process before calling `down`:

```bash
sudo /usr/local/libexec/kryptalink-tun up krypta0 10.77.0.1/30 kryptalink
sudo -u kryptalink /usr/local/bin/kryptalink secure-tunnel --config /etc/kryptalink/krypta0/peer.conf --json
# After stopping that process:
sudo /usr/local/libexec/kryptalink-tun down krypta0
```

The isolated lab exercises this same helper with `--packaged`. It strips every
capability before starting both forwarding processes and checks their live
capability state, traffic, rejection counters, and explicit cleanup. UID 0 in
that lab maps only to the invoking WSL user; it is not host root. The lab does
not boot systemd or verify a two-VM service deployment.

```bash
bash scripts/test_secure_tun_namespaces.sh ./build/kryptalink --packaged
```

With explicit administrator approval, validate the actual systemd sandbox on
a disposable Linux/WSL lab. The test creates a temporary account, runtime-only
units, two connected network namespaces, and a temporary root-owned installation
under `/opt` (some Linux systems mount `/run` with `noexec`).
It checks active restart and failed-start cleanup as well as normal traffic.
It removes these resources and retains logs in a new report directory:

```bash
sudo python3 scripts/test_secure_tun_systemd.py ./build/kryptalink ./build/systemd-report
```

## Compromised credentials and revocation

Operators must provision peer certificates with validity of at most 24 hours
and maintain a renewal procedure. This lifetime is an operational requirement
and is not enforced by the executable. Chain, expiry and exact pin verification
always apply. Configure revocation enforcement by adding ``crl=revocations.pem``
to each peer or hub config. Paths resolve against the config directory.
The optional bundle must contain only PEM CRLs. OpenSSL validates signatures,
issuer coverage, revocation status and validity periods for the complete peer
chain. Missing or invalid CRL material prevents new authentication. Omitting
the field retains the legacy pin-and-chain policy. check-config validates
syntax only. Runtime authentication validates the bundle.

On suspected peer-key compromise, immediately stop the affected tunnel at both
ends. For a hub, stop the hub while removing that peer entry or replacing its
pin. Restart only with the updated configuration. Stopping destroys existing
session keys, which otherwise survive until the session ends. Changing a file
alone does not change an already running process's authorization state.

Generate a replacement private key on its owning peer, issue a fresh
certificate, verify its fingerprint through a trusted channel, and replace the
old pin on every counterpart. Retain the 0600 key permissions and root-owned
configuration directories. An attacker holding the previous key must no longer
match any configured pin. Protect configuration backups from accidentally
restoring revoked access. If the CA signing key is compromised, replace the CA,
all affected certificates and all associated pins before restarting.

Use a dedicated local service account stored in `/etc/passwd` for the packaged
deployment. The helper resolves its UID using the system account database.
Sites using network account lookup must account for lookup delays during setup.

## Maintaining CRLs

Generate CRLs through the issuing CA's managed certificate database, for example
`openssl ca -config ca.conf -revoke compromised-peer.pem` followed by
`openssl ca -config ca.conf -gencrl -out issuer.crl.pem`. Provide a current
signed CRL for each issuer required by the verified chain, including intermediate
CAs when applicable. Concatenate those PEM CRLs into the configured bundle.
Keep the CA signing key outside the tunnel hosts. Distribute the public bundle
through an authenticated administrative channel and install it with root
ownership, service-group read access and no service-user write access.

Replace the bundle atomically before its nextUpdate deadline. A fresh handshake
loads the current file. Existing sessions are not retroactively invalidated.
For immediate revocation, stop affected peers or the hub, publish the updated
bundle and remove or replace compromised pins, then restart with the new policy.
CRL failures during hub renewal prevent new keys from being installed while the
existing session can continue only until its hard lifetime, idle expiry,
packet exhaustion or explicit stop. Automatic OCSP queries and CRL downloads are not implemented.

## Hard authenticated-session lifetime

Both secure modes accept optional `max_session_age_seconds` (2-86400),
defaulting to 300 seconds even for older configurations and positional CLI
invocations. The deadline starts before the handshake and is never refreshed
by traffic. Hub initiators renew before expiry, and an unsuccessful renewal
cannot preserve keys past that deadline. Standalone secure-tunnel exits with
a lifetime error and requires operator restart, which also triggers service
teardown. For unattended continuous operation, use updated hub mode at both
ends, including one-peer clients. A hard deadline can interrupt traffic when
renewal fails. Distributing a current revocation bundle is necessary for CRL
policy to reject subsequent handshakes. Immediate containment still uses stop.

Session deadlines use Linux `CLOCK_BOOTTIME`, a monotonic clock that includes
suspended time. After resume, an expired session cannot forward new packets;
the standalone runtime checks the deadline before processing ready descriptors.
Clock-read failure stops the operation rather than falling back to a clock that
excludes suspend. DTLS handshake and confirmation deadlines use the same clock,
with poll waits capped at 100 ms so a quiet socket is checked promptly on resume.
This does not make a suspended VM run cleanup while it is asleep. Hypervisor
pause/snapshot rollback is distinct from Linux suspend and is not a tested
clock guarantee; stop sessions before snapshot restoration or migration.

## Session packet limit

Each sending key is limited to 2^24 encrypted records. A standalone
`secure-tunnel` exits with an error on exhaustion. Its service does not
automatically restart. Stop and restart both peers to establish fresh keys,
or use a one-peer `secure-hub` configuration for managed retry behavior.
The hub retires an exhausted local session and schedules authentication again.
Updated hub responders accept renewal handshakes while active. Initiators
renew every 300 seconds by default and after half their sending packet budget.
Responder-first exhaustion can pause delivery until the next successful
scheduled renewal. Both endpoints must use updated hub mode. Key cutover can
drop in-flight packets. See MULTI_CLIENT.md for the configurable interval.

## Drop categories and counters

The runtime distinguishes oversized or invalid local packets from malformed,
oversized, wrong-type, wrong-session, or invalid-IP peer traffic. Statistics
separately count TUN reads, frames sent and received, TUN writes, both drop
directions, and interrupted poll calls.

## M4 boundaries

- IPv4 only
- One static peer
- Cleartext payloads
- No peer authentication
- No replay or ordering enforcement
- No retransmission or congestion control
- Manual interface and route configuration

These limitations are intentional. M5 and M6 replace the cleartext session with
authenticated key establishment and an encrypted, replay-protected data plane.
