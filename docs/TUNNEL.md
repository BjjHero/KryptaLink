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
