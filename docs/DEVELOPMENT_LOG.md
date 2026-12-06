# KryptaLink Development Log

This journal explains the project in plain language as it evolves. Each
milestone records what changed, why the design was chosen, how it was tested,
what remains incomplete, and which local Git checkpoint can restore it.

## How to describe the project

KryptaLink is a Linux VPN built in modern C++. It reads IP packets from a TUN
virtual network interface, wraps them in a versioned protocol, encrypts them,
and transports them to another peer over UDP. The receiving peer authenticates
and decrypts each packet before writing the original IP packet into its own TUN
interface.

The implementation is deliberately incremental. We first make resource
ownership and networking safe, then define packet framing, then prove cleartext
forwarding, and only then add authenticated encryption. This order makes faults
easier to isolate and avoids debugging routing, serialization, and cryptography
simultaneously.

## Git safety model

- `main` is the untouched original baseline at commit `5de864d`.
- Each completed milestone has a named local branch and checkpoint commit.
- Generated build output is ignored and can always be recreated.
- Nothing is pushed to GitHub until the project owner explicitly approves it.

To inspect the original baseline without deleting later work:

```bash
git switch main
```

To return to the latest completed work:

```bash
git switch milestone/m4-cleartext-tunnel
```

M4's two-VM acceptance evidence is recorded in
`docs/VM_ACCEPTANCE_LOG.md`.

## M0 - Project foundation

**Branch:** `milestone/m0-foundation`

**Checkpoint:** `339ea9d` (`chore: establish project foundation and roadmap`)

### Problem

The repository contained generated CMake files, object files, and a compiled
binary. Those files are machine-specific, obscure meaningful reviews, and can
become stale. The project also had no automated tests, strict compiler policy,
or continuous-integration definition.

### Changes

- Added `ROADMAP.md` with the ordered milestones and explicit completion rules.
- Added `.gitignore` and removed 36 generated build artifacts from tracking.
- Split the build into a reusable `kryptalink_core` library and the
  `kryptalink` command-line executable.
- Enabled strict compiler warnings with an optional warnings-as-errors mode.
- Integrated tests through CTest.
- Added a Linux CI workflow for GCC and Clang.
- Added the first UDP ownership and validation tests.
- Updated README build and test commands.

### Why this design

Separating the core library from `main.cpp` lets tests exercise production code
without launching the complete program. Keeping builds reproducible ensures a
clean checkout—not a previously generated binary—is what succeeds.

### Validation

After the Linux toolchain became available, the M0 checkpoint configured and
built successfully with CMake, Ninja, GCC 15, and warnings treated as errors.
Its CTest suite passed.

### Limitations at this checkpoint

- TUN descriptors were not yet automatically closed.
- Socket methods returned low-level error values with little context.
- The program was still a UDP echo demonstration, not a VPN tunnel.

## M1 - Safe system primitives

**Branch:** `milestone/m1-safe-primitives`

**Checkpoint:** `702579d` (`feat: harden system resource primitives`)

### Problem

Linux represents sockets and TUN interfaces as integer file descriptors. A
descriptor must be closed exactly once. Copying an owner can cause a double
close, while forgetting to close it leaks a kernel resource. The original
`TunDevice` leaked its descriptor, and networking failures did not preserve
enough operating-system context for diagnosis.

### Changes

- Added `UniqueFd`, a move-only RAII owner for POSIX file descriptors.
- Refactored both `TunDevice` and `UdpSocket` to use `UniqueFd`.
- Disabled copying and made ownership transfer explicit through move operations.
- Added TUN interface-name validation before privileged device operations.
- Changed TUN and UDP failures to typed exceptions that preserve `errno`.
- Added UDP receive-timeout configuration.
- Added local-endpoint inspection for reliable ephemeral-port tests.
- Made send and receive results `[[nodiscard]]` so ignored results are visible to
  the compiler.
- Gave the demo client a five-second receive timeout instead of allowing it to
  hang indefinitely.
- Expanded the test suite to cover descriptor closure, moves, replacement,
  release, validation, timeout reporting, and a real UDP loopback datagram.

### How RAII works here

RAII means the lifetime of a kernel resource follows the lifetime of a C++
object. `UniqueFd` closes its descriptor in its destructor. It cannot be copied,
but it can be moved; after a move, the old object is empty and the new object is
the sole owner. `TunDevice` and `UdpSocket` therefore gain safe cleanup without
duplicating close logic.

### Error-handling model

Programming or input errors, such as an invalid IPv4 address or negative
timeout, produce `std::invalid_argument`. Operating-system failures, such as a
failed bind or expired receive timeout, produce `std::system_error` containing
the original error code. The CLI catches these exceptions at its outer boundary
and prints a useful fatal-error message.

### Validation

- GCC 15 build with all configured warnings treated as errors: passed.
- Clang 21 build with all configured warnings treated as errors: passed.
- Normal CTest run: passed.
- AddressSanitizer and UndefinedBehaviorSanitizer build and tests: passed.
- Synchronized localhost server/client test: passed.
- The server received and echoed the complete 22-byte demonstration payload.
- The client timeout path was also observed when no server was available.

### Limitations at this checkpoint

- TUN creation itself is not exercised yet because that requires elevated Linux
  networking privileges.
- The UDP demo has no VPN frame format, session concept, encryption, or packet
  forwarding.

## M2 - VPN packet protocol

**Branch:** `milestone/m2-packet-framing`

**Checkpoint:** `ec30e4f` (`feat: define versioned VPN frame protocol`)

### Problem

UDP transports independent byte arrays and does not describe what those bytes
mean. Before KryptaLink can forward packets or encrypt traffic, both peers need
one exact binary format for identifying the protocol, interpreting metadata,
checking sizes, and rejecting malformed datagrams.

Without a strict format, two implementations can disagree about integer byte
order or field boundaries. A careless parser can also read past a truncated
packet, accept trailing bytes, allocate from an attacker-controlled length, or
silently interpret a future protocol version incorrectly.

### Changes

- Added the version-1 `VpnFrame` model and `MessageType` enumeration.
- Added explicit serialization to network byte order.
- Added bounded parsing of one complete frame from a C++20 `std::span`.
- Added specific `FrameErrorCode` categories for every rejection class.
- Defined a 28-byte fixed header and a maximum 1400-byte payload.
- Reserved message types for data, handshake initiation, handshake response,
  and keepalive traffic.
- Rejected unknown versions, types, flags, reserved values, inconsistent
  lengths, truncated headers, and oversized frames.
- Added `docs/PROTOCOL.md` as the authoritative byte-level specification.
- Split system-primitive and frame-protocol tests into separate CTest targets.
- Enforced standard C++20 mode, without GNU language extensions, on every
  target.

### How the frame works

Each UDP datagram will contain exactly one KryptaLink frame. The first four
bytes contain the ASCII marker `KRTL`. The header then carries the protocol
version, message type, flags, session ID, sequence number, payload length, and a
reserved field. All multi-byte integers are written most-significant byte first
so machines with different native representations agree on the wire format.

The fixed 28-byte header plus a 1400-byte maximum payload produces a maximum
1428-byte frame. With outer IPv4 and UDP headers, it remains below a typical
1500-byte Ethernet MTU and leaves room for later authenticated-encryption
overhead.

### Fail-closed parsing

The parser accepts only the currently documented version, message types, and
flags. It requires the declared payload length to match the datagram exactly.
It does not attempt to guess a version, ignore trailing bytes, or downgrade an
unknown feature. This makes compatibility decisions explicit and reduces the
input surface available to an attacker.

### Validation

- GCC 15 strict C++20 build with warnings treated as errors: passed.
- Clang 21 strict C++20 build with warnings treated as errors: passed.
- AddressSanitizer and UndefinedBehaviorSanitizer build and tests: passed.
- Exact documented byte-layout test: passed.
- Round trips for empty, normal, and maximum-size payloads: passed.
- All 28 possible truncated fixed-header lengths were rejected.
- Unsupported metadata, nonzero reserved data, truncated payloads, trailing
  bytes, oversized declarations, and oversized datagrams were rejected with
  their expected error categories.
- Both CTest targets passed 100 consecutive repetitions without a failure.

### Limitations at this checkpoint

- The UDP demo does not use `VpnFrame` yet; transport integration belongs to M3.
- Message-specific state rules are not enforced until the transport and
  handshake state machines exist.
- Frames are not encrypted, authenticated, or replay-protected.
- No TUN packet forwarding occurs yet.

## M3 - UDP transport runtime

**Branch:** `milestone/m3-udp-transport`

**Checkpoint:** `d6e2a56` (`feat: add single-peer UDP transport runtime`)

### Problem

M2 could convert a frame to bytes and parse it again, but it did not connect
that protocol to a real peer or provide a long-running receive loop. The raw UDP
demo accepted arbitrary senders, silently depended on buffer sizing, and had no
structured distinction between routine timeouts, malformed traffic, oversized
datagrams, or fatal socket failures.

The runtime also needed a bounded way to stop. A permanently blocking receive
would prevent a process from responding promptly to a shutdown request.

### Changes

- Added `UdpTransport`, a connected point-to-point transport for one configured
  numeric IPv4 peer and nonzero UDP port.
- Connected M2 serialization and parsing to real UDP send and receive paths.
- Used Linux `MSG_TRUNC` reporting to detect an oversized datagram before
  parsing its incomplete buffer contents.
- Added transport events for frames, timeouts, interrupted calls, malformed
  frames, and oversized datagrams.
- Added frame and diagnostic callbacks to the receive loop.
- Added atomic counters for sent, received, malformed, oversized, timed-out, and
  interrupted operations.
- Added atomic and predicate-based graceful stop controls.
- Required a positive receive polling interval so shutdown cannot be blocked by
  an unbounded receive.
- Changed the CLI demonstration to exchange complete versioned `VpnFrame`
  datagrams between fixed local peer ports.
- Added signal-safe `SIGINT` and `SIGTERM` handling to the server demonstration.
- Added `docs/TRANSPORT.md` as the transport architecture and behavior
  specification.

### Why connected UDP

The first VPN topology has one statically configured peer at each end. Calling
`connect()` on a UDP socket does not create a stream, but it lets the kernel
filter incoming datagrams to the configured source address and port. This is a
simple and appropriate boundary for M3.

Connected UDP filtering is not authentication. An attacker may still observe,
alter, or potentially spoof network traffic. Peer identity is established
cryptographically in M5.

### Receive and dispatch behavior

The transport receives into a buffer exactly as large as the maximum M2 frame.
Linux reports the original datagram size even if the buffer was too small. An
oversized datagram is classified and dropped without parsing. Complete
datagrams pass to `parseFrame()`; valid frames reach the frame callback, while
parser failures reach only the optional diagnostic callback.

Expected timeout and interruption conditions become events so the run loop can
continue. Unexpected socket failures remain exceptions and stop the loop rather
than being hidden.

### Graceful shutdown

The default receive poll interval is 100 milliseconds. Between polls, `run()`
checks both its atomic stop request and an optional external predicate. The CLI
signal handler only writes a `sig_atomic_t` flag; allocation, logging, frame
processing, and socket operations remain outside the signal handler.

### Validation

- GCC 15 strict C++20 build with warnings treated as errors: passed.
- Clang 21 strict C++20 build with warnings treated as errors: passed.
- AddressSanitizer and UndefinedBehaviorSanitizer build and tests: passed.
- Three CTest groups covering primitives, frames, and transport: passed.
- Transport tests covered missing peer configuration, nonzero peer ports,
  two-peer exchange, timeout classification, truncation, malformed traffic,
  oversized traffic, continued dispatch after bad input, statistics, stop
  requests, and filtering of unrelated senders.
- The transport suite passed 100 consecutive repetitions.
- The real CLI exchanged a 50-byte frame carrying the 22-byte demonstration
  payload and verified every echoed field and byte.
- A controlled `SIGTERM` stopped the server cleanly and produced accurate final
  counters: one received frame, one sent frame, zero malformed frames, and zero
  oversized datagrams.

### Limitations at this checkpoint

- Connected UDP peer filtering is not cryptographic peer authentication.
- Session IDs and sequence values are carried but not yet enforced.
- Traffic remains cleartext and has no replay protection.
- The transport does not provide retransmission or congestion control.
- TUN packet forwarding, routes, and interface configuration begin in M4.
- The current CLI ports are demonstration constants; general configuration is
  introduced in M7.

## M4 - Cleartext TUN tunnel

**Branch:** `milestone/m4-cleartext-tunnel`

**Initial code checkpoint:** `40977df` (`feat: add cleartext TUN tunnel runtime`)

**Accepted implementation checkpoint:** `9179e93f024a`

**Status:** Complete

### Problem

M3 could exchange framed data over UDP, but it did not move real IP packets
between virtual network interfaces. M4 must prove the complete forwarding path
before encryption is introduced: TUN packet to frame to UDP on one peer, then
UDP to frame to TUN on the other peer.

### Changes

- Added a packet-device abstraction so the forwarding loop can use either a
  real Linux TUN interface or a packet-preserving test double.
- Added safe TUN reads and writes with typed operating-system errors.
- Added strict structural validation for IPv4 packets, including version,
  header length, and exact total length.
- Added `TunnelRuntime`, which polls TUN and UDP together, frames outbound
  packets with a configured session ID and increasing sequence number, and
  writes valid inbound packets back to TUN.
- Enforced data-frame type and session matching at the tunnel boundary.
- Added counters and diagnostics for forwarded and dropped traffic.
- Added a `tunnel` CLI mode with validated numeric arguments and signal-driven
  shutdown.
- Added `docs/TUNNEL.md`, `docs/VM_TESTING.md`, and a small TUN configuration
  helper to make the privileged acceptance test reproducible.

### Why test without privileges first

Creating and configuring a real TUN interface requires Linux networking
privileges. The forwarding logic itself does not. A Unix datagram socket pair
provides packet boundaries and a pollable file descriptor, allowing the same
runtime to be tested for ordering, framing, validation, drops, and shutdown
without granting elevated privileges to routine unit tests.

This separation makes failures easier to identify. The automated tests verify
the forwarding algorithm; the two-VM gate will verify the kernel TUN device,
routes, permissions, and real network path.

### Validation completed before VM testing

- GCC 15 strict C++20 build with warnings treated as errors: passed.
- Clang 21 strict C++20 build with warnings treated as errors: passed.
- AddressSanitizer and UndefinedBehaviorSanitizer build and tests: passed.
- Four CTest groups covering primitives, frames, transport, and tunnel runtime:
  passed.
- Tunnel-runtime suite passed 100 consecutive repetitions.
- Tests covered outbound ordering, peer-to-TUN forwarding, malformed and
  oversized frames, wrong frame type, wrong session, invalid local and remote
  IPv4 packets, missing dependencies, and pre-requested shutdown.
- The CLI rejected a zero session ID before attempting privileged TUN creation.

### Privileged two-VM acceptance

The project owner approved SSH and privileged TUN operations. Checkpoint
`9179e93f024a` was transferred directly, without GitHub, to two Ubuntu 24.04
VirtualBox VMs. It passed strict GCC 13 and Clang 18 builds and all four test
groups on both machines.

The peers used `10.77.0.1/30` and `10.77.0.2/30` over connected UDP port 51820
with session ID 424242. Concurrent ten-packet pings passed in both directions
with zero loss. Each peer stopped with 20 TUN reads, 20 sent frames, 20 received
frames, 20 TUN writes, and zero local or peer drops. After `SIGTERM`, both TUN
interfaces and UDP sessions disappeared.

The first run exposed Linux-generated IPv6 link-local traffic on the IPv4-only
TUN. The helper now disables IPv6 only on that interface before it is brought
up. The VM transfer also exposed Windows CRLF conversion in Git archives; a
`.gitattributes` policy now guarantees LF shell scripts. Both corrections were
revalidated from the actual transferred archive. Full commands, intermediate
observations, timings, counters, and cleanup evidence are recorded in
`docs/VM_ACCEPTANCE_LOG.md`.

### Limitations at this checkpoint

- Payloads remain cleartext and unauthenticated.
- Sequence numbers are generated but replay protection is deferred to the
  cryptographic protocol milestone.
- The runtime supports one statically configured IPv4 UDP peer and IPv4 TUN
  payloads only.
- Interface addresses and routes are configured externally rather than by the
  process.

## M5 - Authenticated secure sessions

**Branch:** `milestone/m5-authenticated-sessions`

**Starting checkpoint:** `6c1a3ca` (completed M4 acceptance).

### Dependency baseline

Both Ubuntu lab VMs report OpenSSL 3.0.13 and WSL reports 3.5.5. Each
environment has `libssl-dev` and `pkg-config` installed. Target the OpenSSL 3.0
API and include a build against that version in M5 validation.

### Handshake choice

Use OpenSSL's mutually authenticated
[DTLS 1.2](https://www.rfc-editor.org/rfc/rfc6347.html) for M5. DTLS preserves
UDP datagrams and handles handshake retransmission. The M5 handshake runs on
its own connected UDP socket with explicit initiator and responder roles.
This requires a separate control endpoint per peer and leaves the tested M4
packet format and forwarding path intact. Start with an unprivileged loopback
prototype before using the VMs.

Each peer has a dedicated X.509 certificate and private key. Operators
provision trust out of band through a lab CA and the SHA-256 fingerprint of
the expected peer certificate. Both endpoints require normal certificate
validation and an exact peer fingerprint match. Use ephemeral X25519 and
require [Extended Master Secret](https://www.rfc-editor.org/rfc/rfc7627.html)
to bind the keying material to the handshake transcript. Disable resumption
and renegotiation so each connection performs a fresh handshake.

After OpenSSL finishes the handshake and the application verifies the peer
and Extended Master Secret, derive a session seed through the
[DTLS exporter](https://docs.openssl.org/3.0/man3/SSL_export_keying_material/).
Use [HKDF-SHA256](https://docs.openssl.org/3.0/man7/EVP_KDF-HKDF/) with
separate, versioned labels for initiator-to-responder and responder-to-initiator
keys. Keep the seed and keys in memory, exclude them from logs, and discard
them on failure or session close. M5 exposes the resulting keys to later
integration. M6 defines the data record protection and when the forwarding
path can activate a session.

### Implementation and acceptance

- First prove a full authenticated exchange on loopback with OpenSSL 3.0 and
  test certificates. Check the negotiated version, group, and Extended
  Master Secret on both ends before deriving keys.
- Drive retransmission with OpenSSL's DTLS timers and impose an overall
  monotonic handshake deadline. A timeout or fatal error closes the attempted
  session. A retry starts a fresh handshake.
- Verify that each peer's send key equals the other's receive key, the two
  directions use distinct keys, and a fresh handshake produces fresh keys.
- Verify that missing or incorrect credentials, an unexpected peer
  certificate, an incomplete handshake, or replayed traffic from an older
  session cannot establish a session. Check that dropped or duplicated
  datagrams can be handled within the deadline without producing a second
  session.
- Schedule two-VM validation after loopback acceptance.

### Loopback probe

`kryptalink_session_probe` runs both roles in one process over separate
connected UDP sockets bound to loopback. It validates both certificate
chains and pins, checks the negotiated DTLS parameters, and compares the
directional keys from two fresh exchanges. The probe reports success or
failure without printing key material. The build option is off by default
so the M4 tunnel can still build without the OpenSSL development package.

Run from the repository root in WSL. Use temporary lab certificates with
RSA keys for the prototype's ECDHE-RSA cipher suite.

```bash
cmake -S . -B cmake-build-m5 -G Ninja \
  -DKRYPTALINK_BUILD_SESSION_PROBE=ON \
  -DKRYPTALINK_WARNINGS_AS_ERRORS=ON
cmake --build cmake-build-m5

umask 077
cert_dir=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -noenc -days 2 \
  -subj '/CN=KryptaLink temporary CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$cert_dir/ca.key" -out "$cert_dir/ca.pem"

for peer in initiator responder; do
  openssl req -new -newkey rsa:2048 -noenc -subj "/CN=$peer" \
    -keyout "$cert_dir/$peer.key" -out "$cert_dir/$peer.csr"
  openssl x509 -req -days 1 -in "$cert_dir/$peer.csr" \
    -CA "$cert_dir/ca.pem" -CAkey "$cert_dir/ca.key" -CAcreateserial \
    -out "$cert_dir/$peer.pem"
done

fingerprint() {
  openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d :
}
initiator_pin=$(fingerprint "$cert_dir/initiator.pem")
responder_pin=$(fingerprint "$cert_dir/responder.pem")

./cmake-build-m5/kryptalink_session_probe "$cert_dir/ca.pem" \
  "$cert_dir/initiator.pem" "$cert_dir/initiator.key" "$responder_pin" \
  "$cert_dir/responder.pem" "$cert_dir/responder.key" "$initiator_pin"
```

Expect exit code zero and the mutual authentication and directional key
success message. Repeat with the first pin argument changed from
`$responder_pin` to `$initiator_pin`. Expect exit code 1 and a peer certificate
fingerprint mismatch. Keep the temporary private keys out of the repository.

On 2026-12-02, the probe built in WSL with GCC 15.2 and OpenSSL 3.5.5 with
warnings treated as errors. All four existing CTest groups passed. The
loopback probe passed with the expected pins, including directional-key
agreement, direction separation, and fresh key material across exchanges.
It rejected a wrong certificate pin on each side with exit code 1 and a
fingerprint mismatch diagnostic.

### OpenSSL 3.0 and two-VM probe

On 2026-12-02, both Ubuntu VMs built checkpoint `ac91b1c` with GCC 13.3,
OpenSSL 3.0.13, and warnings as errors. All four CTest groups passed on each
VM and in WSL. The two-VM probe used the VirtualBox host-only network.
Krypta A initiated from `192.168.56.101:51821` and Krypta B responded at
`192.168.56.102:51821`. Both processes exited successfully after checking
the other's pinned certificate and confirming directional key agreement.
The run used fresh leaf keys generated on each VM and certificates issued
by a temporary lab CA.

The probe's network mode takes a local and remote UDP endpoint, a locally
provisioned certificate and key, a CA certificate, and the expected peer
pin. Start the responder before the initiator.

```text
kryptalink_session_probe peer <initiator|responder> <local-ip> <local-port> <peer-ip> <peer-port> <ca.pem> <cert.pem> <key.pem> <peer-pin>
```

Each side derives a probe-only confirmation value from its outbound key
using a separate HKDF label and sends it inside DTLS. The other side
independently calculates the expected value from its inbound key. The
probe logs the result without exposing the session seed or keys.

### UDP fault coverage

The WSL test relayed datagrams between two local probe processes. It dropped
the first initiator datagram and duplicated the first retry. Both peers still
confirmed their keys. The relay then sent the previous initiator's recorded
datagrams to a new responder without a live initiator. The new responder
rejected the attempt and never reported an authenticated session.

The harness takes the same certificate and fingerprint arguments as the
loopback probe, preceded by its executable path. Run it in WSL after the
certificate setup above.

```bash
python3 tests/session_udp_faults.py ./cmake-build-m5/kryptalink_session_probe \
  "$cert_dir/ca.pem" "$cert_dir/initiator.pem" "$cert_dir/initiator.key" "$responder_pin" \
  "$cert_dir/responder.pem" "$cert_dir/responder.key" "$initiator_pin"
```

### Reusable session interface

Checkpoint `2e21790` extracts `kryptalink_sessions` and its public
interface in [secure_session.hpp](../include/secure_session.hpp).
Enable `KRYPTALINK_BUILD_SESSIONS` to build just the library, or
`KRYPTALINK_BUILD_SESSION_PROBE` to build the CLI against the same API.

`establishSession` consumes a bound control socket, validates the
configured peer, and completes directional key confirmation. It returns
local `send` and `receive` keys as move-only owners that clear their
bytes on destruction. The control socket closes on return or failure.
M6 owns data-plane activation, packet protection, and rotation policy.
The confirmation exchange demonstrates agreement at both endpoints on a
successful run. A lost final confirmation can leave the responder
completed locally while the initiator times out, so data-plane activation
needs its own handling for that case.

The UDP fault harness now also flips an authentication byte in each
protected initiator Finished record it sees. It checks that the relay
actually changed a record and that both peers exit without returning an
authenticated session.

### M5 closeout

Checkpoint `2e21790` passed the four CTest groups and the loopback
authentication, wrong-pin, loss, duplication, stale traffic, and Finished
tampering checks in WSL (OpenSSL 3.5.5) and on VM B (OpenSSL 3.0.13). The
library-only build also passed in WSL. VM A built the same checkpoint with
OpenSSL 3.0.13 and printed passing results for all four CTest groups.
Its SSH connection stalled before returning the final probe outcome.
The earlier cross-VM run used `ac91b1c`, before the library extraction.

M5 is complete. The next milestone uses the session keys to authenticate
and encrypt tunnel packets in both directions and enforce replay protection.

## M6 - Encrypted data plane

**Branch:** `milestone/m6-encrypted-data-plane`

### Record-layer checkpoint

`kryptalink_data_plane` consumes the directional keys from M5 and seals
and opens type 5 frames. It uses OpenSSL AES-256-GCM, a monotonically
increasing nonce sequence, and a bitmap that tracks the 64 most recent
authenticated sequence positions. The fixed UDP wire limit leaves 1384
bytes for each encrypted IP packet. The format is defined in
[the protocol reference](PROTOCOL.md#encrypted-data-record).

Build and run the record tests with
`-DKRYPTALINK_BUILD_DATA_PLANE=ON` and CTest. The build option also
enables the authentication library.

On 2026-12-02, all five CTest groups passed in WSL with GCC 15.2 and
Clang 21.1.8 using OpenSSL 3.5.5. The encrypted-record tests verified
bidirectional recovery, authenticated headers, ciphertext and tag
tampering, cleartext-type rejection, replay, loss and reordering,
the wire-size limit, and rejection of old traffic after key rotation.

### Encrypted forwarding checkpoint

The opt-in `secure-tunnel` command performs the M5 handshake before creating
a TUN device. It uses the negotiated keys with the M6 record layer and the
existing UDP forwarding loop. The interface helper accepts an explicit
1384-byte MTU for this mode. The legacy `tunnel` command still provides the
M4 cleartext path.

The unprivileged integration test uses the same forwarding loop, a simulated
packet device, and real loopback UDP. It verifies that outbound packets
appear as authenticated encrypted records and that exactly one valid inbound
record reaches the packet device while cleartext, a tampered tag, and a
replayed record are dropped. The test also checks the encrypted MTU limit.
The M6 acceptance gate uses real TUN devices in isolated network namespaces.

All five CTest groups passed in WSL with GCC and Clang with secure mode
enabled. The default build without OpenSSL also passed all four baseline
test groups. The interface helper passed Bash syntax validation.

### M6 namespace acceptance

On 2026-12-03, two copies of the secure tunnel from `53653ad` authenticated
and exchanged encrypted traffic through real TUN devices in isolated WSL
network namespaces. Both sides received replies to three ordinary pings and
one 1384-byte IPv4 packet sent with fragmentation disabled. Packet loss was
zero in both directions.

The isolated UDP relay forwarded each original protected record, one copy
with an altered authentication tag, and one duplicate. Each peer sent 8
records, received 24, delivered the 8 originals to TUN, and rejected the
other 16. After shutdown, both TUN interfaces and the peers' control and
data sockets were gone. The five WSL CTest groups also passed.

Reproduce from the repository root on Linux with user and network namespaces,
`/dev/net/tun`, iproute2, ping, OpenSSL, and Python 3 available. Build the
`kryptalink` binary with `KRYPTALINK_BUILD_DATA_PLANE=ON` first.

```bash
bash scripts/test_secure_tun_namespaces.sh ./cmake-build-m6/kryptalink
```

The namespace result satisfies the roadmap gate for M6. The separate
VirtualBox run remains unverified because VM A requires interactive sudo
and VM B timed out over SSH during the readiness check.

## M7 - Configuration and operations

**Branch:** `milestone/m7-configuration-operations`

The secure tunnel accepts a peer settings file. The positional CLI and the
file entry point share validation for the role, interface name, IPv4
addresses, ports, session ID, and certificate pin. File paths resolve
relative to the configuration file. `check-config` checks settings without
opening a socket or testing credentials. The [operator example](TUNNEL.md#peer-configuration-m7)
shows both commands and how to adapt the settings for the other peer.

On 2026-12-03, all six CTest groups passed in WSL with GCC and OpenSSL
3.5.5. The real-TUN namespace regression passed with a config-file initiator
and a positional-CLI responder, including maximum-size IPv4 packets,
modified records, replays, and cleanup.

The secure config command now accepts `--json` for startup, drop, failure,
and shutdown events. All six CTest groups passed in WSL, including a JSON
startup-error check. The real-TUN test validated 16 JSON drop events and
startup and shutdown records while the other peer used default text logs.
The runbook documents foreground setup and teardown. A packaged
least-privilege deployment remains open.

### M7 packaged operation closeout

On 2026-12-03, implementation checkpoint `e4289ca` on
`milestone/m7-configuration-operations` added CMake installation of the secure
binary, the `kryptalink-tun` helper, a systemd service template, and peer/network
examples. This closes the remaining manual interface-configuration gap.
The [installation runbook](TUNNEL.md#packaged-least-privilege-operation-m7)
documents account creation, credential permissions, validation, startup,
diagnosis, and teardown without source changes.

The helper creates a persistent TUN assigned to the dedicated service user,
sets IPv4 addressing and MTU 1384, and disables interface-local IPv6. An owned
persistent TUN lets its owner attach without `CAP_NET_ADMIN`. Only preparation
and cleanup require networking privileges; the forwarding process has no
capabilities. No file capabilities, default routes, NAT, or firewall changes
are installed. Persistent means the interface survives descriptor closure,
so explicit teardown is required after stopping the process. The service
template supplies that ordering and runs cleanup after startup failures.
The helper refuses existing interfaces on setup and unmarked interfaces on
teardown, rolls back partial setup, and accepts repeated teardown of an
absent interface. Installed config directories and privileged network settings
are root-owned; private keys are readable by their dedicated service owner.

Validation used Ubuntu 26.04 in WSL, GCC 15.2.0, and OpenSSL 3.5.5:

- A fresh secure configure/build with warnings treated as errors passed all
  six CTest groups. A fresh baseline build passed all four baseline groups.
- CMake installation into `cmake-build-m7/stage` produced the binary, executable
  helper, unit, and examples without changing the host installation.
- The namespace test passed using the staged binary and helper with
  `--packaged`. Both live forwarding processes had zero effective, permitted,
  bounding, and ambient capabilities and `NoNewPrivs=1`. Namespace UID 0 mapped
  to the invoking unprivileged WSL user; this was not host-root execution.
- Each direction received three ordinary ping replies and one 1384-byte IPv4
  reply with fragmentation disabled, with zero packet loss. Each peer sent
  8 records, received 24, wrote 8 originals to TUN, and rejected 16 altered or
  replayed records. JSON counters and text counters matched expectations.
- Invalid-address setup and replacement of an existing interface were rejected.
  Explicit teardown removed both persistent TUNs and connected routes, repeated
  teardown succeeded, and removal of unmanaged `lo` was refused. Both peers'
  control and data UDP sockets were absent after shutdown.
- The original non-persistent real-TUN namespace regression also passed.
- Bash syntax validation and Git whitespace checks passed. `systemd-analyze
  verify` passed with executable paths redirected to the staged package. The
  original-path check reported the deliberately uninstalled `/usr/local`
  executables as missing. WSL's Windows-mounted filesystem also produced
  executable/world-writable unit-file mode warnings during static verification;
  install files on a native Linux filesystem with the documented ownership.
  No required lab dependency was missing. Optional `rg` was absent inside WSL;
  local systemd reference inspection used `grep` instead.

Reproduce the secure build and staged-package acceptance from the repository:

```bash
cmake -S . -B cmake-build-m7 -DKRYPTALINK_BUILD_DATA_PLANE=ON \
  -DKRYPTALINK_WARNINGS_AS_ERRORS=ON
cmake --build cmake-build-m7 --parallel 2
ctest --test-dir cmake-build-m7 --output-on-failure
DESTDIR="$PWD/cmake-build-m7/stage" cmake --install cmake-build-m7
KRYPTALINK_TUN_HELPER=./cmake-build-m7/stage/usr/local/libexec/kryptalink-tun \
  bash scripts/test_secure_tun_namespaces.sh \
  ./cmake-build-m7/stage/usr/local/bin/kryptalink --packaged
bash scripts/test_secure_tun_namespaces.sh ./cmake-build-m7/kryptalink
cmake -S . -B cmake-build-m7-baseline -DKRYPTALINK_WARNINGS_AS_ERRORS=ON
cmake --build cmake-build-m7-baseline --parallel 2
ctest --test-dir cmake-build-m7-baseline --output-on-failure
```

M7 is complete against its operator-workflow gate. The lab does not boot
systemd, so the template's actual service-manager lifecycle and sandbox remain
unverified. The encrypted two-VM run also remains unverified and needs fresh
owner approval before any privileged VM test. All M4 acceptance records were
preserved. No host service was installed or started, no VM was accessed, and
GitHub publication remains pending explicit direction. Multi-client support
and release hardening remain M8 and M9 work.

### Additional M7 service lifecycle validation

On 2026-12-03, the owner approved a temporary root/systemd WSL lab and a new
two-VM deployment test. `scripts/test_secure_tun_systemd.py` exercised the
packaged unit with paths redirected to a root-owned temporary installation,
a dedicated non-root account, and two isolated network namespaces. Both live
processes had the dedicated UID, zero effective/permitted/bounding/ambient
capabilities, and `NoNewPrivs=1`. Start, an active restart of both services,
stop, and missing-private-key startup failure all passed. Each successful
session delivered ordinary and 1384-byte IPv4 pings both ways with zero loss;
each peer's shutdown log recorded 8 packets delivered. No TUN interfaces or
configured UDP sockets remained after stop or failed startup. The temporary
accounts, namespaces, runtime units, installation, and credentials were removed.
Logs are retained locally under `cmake-build-m7/systemd-lab-2`.

The approved SSH readiness checks found VM A reachable at `user@192.168.56.101`
with the required commands and TUN, but sudo requires interactive authentication.
VM B at `192.168.56.102` timed out. No privileged VM operation or source transfer
was performed. The owner was asked to start/check VM B and use console-side
sudo scripts without disclosing a password. Two-VM encrypted operation remains
unverified; the WSL result now verifies the actual service-manager lifecycle
and sandbox rather than only the unit syntax.

### M7 encrypted two-VM acceptance

The owner then started both VMs and launched the bounded console-side sudo
runners. Both Ubuntu 24.04 VMs built checkpoint `010efba` with GCC 13.3.0,
OpenSSL 3.0.13, warnings as errors, and all six CTest groups passing.
The first attempt failed before execution because `/run` is mounted `noexec`
on both machines. The test runner was corrected to install executables into
a temporary root-owned `/opt` directory; mount policy was left unchanged.

The second attempt passed mutual authentication, dedicated non-root UID,
zero capability sets, `NoNewPrivs=1`, and bidirectional traffic. Each direction
received 10/10 ordinary pings and 1/1 maximum-MTU ping with zero loss. Each
peer's final JSON counters recorded 22 records sent, received, and delivered,
with zero drops. Service stop removed the TUN, connected route and UDP sockets.
Runtime units, temporary accounts, executable installations and credential
copies were removed; the disposable original private keys were also deleted.
The committed [acceptance record](VM_SECURE_ACCEPTANCE_LOG.md) links retained
public logs. All M4 records and files were preserved. The encrypted two-VM
deployment is now verified for this checkpoint.

## M8 - Static multi-client hub

Branch: `milestone/m8-multiclient-server`, based on M7 plus the VM acceptance
record at `3ce5d75`. The new `secure-hub` command owns one TUN, a bounded set of
per-peer connected UDP transports, and independent DTLS handshake workers.
Static port pairs retain the existing authenticated protocol while allowing
concurrent clients without sharing keys, nonce counters or replay windows.
The data-plane owner installs completed key pairs atomically; workers do not
touch live routing or replay state. Signal state is a lock-free atomic and
pending handshakes support cancellation at bounded poll intervals.

`PeerRouter` selects an exact outbound destination and checks the local source.
Inbound records must authenticate for their endpoint and match that client's
authorized source and the hub destination. Client-to-client and arbitrary
subnet forwarding are denied. Each peer expires independently on inactivity,
destroys its keys, and retries authentication with fresh key material. There
is no buffering during reconnect. The [hub runbook](MULTI_CLIENT.md) documents
configuration, credentials, addressing, service commands, limits and events.

On 2026-12-03 the strict GCC 15.2/OpenSSL 3.5.5 build passed all eight CTest
groups. New router tests covered cross-peer ciphertext/replay isolation,
source spoofing, destinations, invalid tables, expiry and old-key rejection.
Config tests rejected duplicate fields, routes, pins, ports, session IDs and
invalid bounds. A three-node unprivileged namespace lab passed concurrent
clients, bidirectional ordinary and maximum-MTU traffic with zero steady-state
loss, idle expiry, fresh sessions, rejection of B's certificate on A's endpoint,
and A reconnecting while B continued forwarding. All runtime capability sets
were empty; TUNs and sockets were removed. Logs are retained locally under
`cmake-build-m7/hub-lab-4`. The first lab exposed a harness readiness race after
key agreement: traffic began before both data planes activated. The harness
now waits for both endpoints' activation events; reconnect gaps remain an
explicit packet-loss limitation, not a reliability guarantee.

The original packaged two-peer encrypted regression also passed, including
16 modified/replayed records rejected per peer. M8 is complete for the static
hub scope. Multi-VM hub operation, dynamic/shared-port clients, transparent
roaming, direct client-to-client forwarding, and the new hub unit's actual
systemd lifecycle have not been verified or added by this checkpoint.

## M9 - Release hardening

Branch `milestone/m9-release-hardening` builds on M8 checkpoint `4df30f4`. On 2026-12-03 all eight optimized and sanitized test groups passed. The sanitized hub service passed active restart and failed-start cleanup. The [release checks](RELEASE_CHECKS.md) record bounded fuzzing, benchmark and archive results. Dependency assessment and external review remain open.

## Documentation standard for future milestones

Every completed milestone must update this journal with:

1. The problem being solved.
2. The implementation and important design decisions.
3. A plain-language explanation of new concepts.
4. Exact validation performed and its outcome.
5. Known limitations and deferred work.
6. The local branch and checkpoint commit.

Protocol formats and security decisions will additionally receive dedicated
documents under `docs/` when introduced.

### Additional M9 verification

The resumed OpenSCAP evaluation completed with 16 applicable notices for the wider WSL environment. The selected OpenSSL and GNU C Library definitions evaluated false. An independent release build and its archive matched the existing release build byte-for-byte. The encrypted TUN measurement delivered all 5,000 paced UDP payloads at 35.10 Mbit/s with zero loss. Public summaries are retained under docs/evidence/m9-2026-12-03. Environment remediation and independent protocol/security review remain open release gates.

### M9 post-reboot assessment

Both VMs booted kernel 6.8.0-151-generic and passed six CTest groups each. Their active kernel meets all six flagged notice thresholds. Retained 6.8.0-138 fallback packages keep the installed-package findings open pending an operator cleanup decision. Corrected scan summaries report no error or unknown results. Independent security review remains outstanding.

### M9 post-cleanup scans

On 2026-12-03, both VM inventories passed the Canonical USN OCI evaluation with 1,730 false definitions and zero applicable patch notices, errors or unknowns after the owner removed old kernel images, modules and headers. WSL also had zero applicable patch notices. The running VM kernels remain 6.8.0-151 and package audits are clean. Summaries are committed under docs/evidence/m9-2026-12-03/post-cleanup. Independent protocol/security review remains pending.

### Security review follow-up

On branch fix/security-review-followup, handshake retry delays now double per peer from one second to a 60-second cap, with jitter and reset on successful authentication. Nine GCC release CTest groups passed. The opt-in encrypted-record exhaustion test exercised all 2^24 allowed packets, rejected two subsequent sends, and verified that fresh keys restart sequence allocation at one. The three-node real-TUN lab passed maximum-MTU traffic, idle expiry, certificate isolation and reconnect. Continuous client B traffic remained lossless during client A's failed authentication and reconnect. Evidence is retained locally under cmake-build-m9-release/review-backoff-lab-2. An earlier lab attempt allowed B to expire while waiting for A, so the harness now maintains B traffic during that isolation check.

The operator runbook now documents compromised peer/CA response, operational certificate lifetime policy and standalone packet-limit shutdown. CRL/OCSP checking and coordinated rekey while a counterpart remains active remain open. The supplied Claude report was inspected and left unchanged. Its replay-slot, HKDF salt, whitespace and automatic-rekey claims were assessed in docs/SECURITY_REVIEW.md. Specialist review and explicit disposition of remaining limitations are still required before closing M9.

### Active-session renewal remediation

The security follow-up branch now keeps responder handshake listeners available during active data sessions. Initiators renew every 300 seconds by default, configurable through optional rekey_interval_seconds (1-86400), and request renewal after half their sending packet budget. Existing seven-setting hub configurations retain compatibility through the default. Quiet active-responder listener timeouts reopen the listener without authentication-failure backoff. Authentication failures retain bounded backoff and preserve the existing data keys while valid.

Nine release and ASan/UBSan CTest groups passed. An additional active-replacement regression verified old-key rejection, fresh replay state and preservation of another peer's session in both builds. The real-TUN periodic-renewal labs passed with no idle expiry. The release and sanitizer two-second renewal runs each delivered 80/80 pings. A 12-second interval run crossed quiet-listener timeouts and delivered 300/300 pings, with repeated fresh authentication. Public evidence is retained under docs/evidence/security-review-followup/rekey. The normal three-node expiry, hostile-certificate and reconnect regression also passed. The actual 2^24 exhaustion test passed again and verified the half-budget renewal signal.

Automatic renewal requires updated secure-hub mode at both endpoints, including one-peer clients. Standalone secure-tunnel still requires explicit restart. Responder-first exhaustion can pause that direction until the next successful scheduled renewal, and immediate old-key retirement can drop in-flight packets at cutover. Revocation enforcement policy and specialist review remain open M9 requirements.

### CRL enforcement remediation

Optional crl configuration now loads PEM CRL-only bundles into the peer verification store and enables OpenSSL CRL_CHECK plus CRL_CHECK_ALL for the verified chain. Both secure-tunnel config files and secure-hub configs resolve the bundle relative to their own directory. Legacy configs and positional arguments retain existing behavior. The session API and probe also accept an optional CRL path. Every handshake loads the current bundle, including hub renewal. Invalid CRL files cannot extend the CA trust store or prompt for passwords. Existing sessions require explicit stop for immediate revocation. Operators manage CRL issuance, authenticated distribution and timely renewal.

The release suite passed all ten CTest groups. Thirteen real mutual-DTLS cases verified valid/legacy peers, missing and malformed files, CA/mixed bundles, password-protected key input, expired/future CRLs, bad signatures, unrelated issuers and revoked peers with matching pins. Public results are retained under docs/evidence/security-review-followup/crl/validation.txt. A CRL-enabled real-TUN release lab passed concurrent clients, maximum-MTU traffic, expiry, certificate isolation and reconnect. The sanitizer lab passed repeated active-session renewal with CRLs. The final ASan/UBSan run also passed all ten CTest groups. CI now enables the probe and revocation tests in secure builds. No privileged VM test was performed for these changes.

### Hard authenticated-session lifetime, 2026-12-05

The follow-up branch now enforces optional max_session_age_seconds (2-86400, default 300) in both secure modes. The hub has an immutable per-session deadline based on handshake start, independent of idle activity and retry failures. Using handshake start also bounds validation that was already in flight when a CRL file was replaced. Initiators schedule renewal at the earlier of their configured interval or half the hard lifetime. Delayed results past the hard age cannot reactivate data forwarding. Standalone secure-tunnel exits with a lifetime error and service cleanup rather than retaining old keys indefinitely. Existing positional calls use the same 300-second default. Unattended use should run updated hub mode, including one-peer clients.

All ten release and ASan/UBSan CTest groups passed, along with four baseline groups. Deterministic tests exercised continuous bidirectional traffic, exact expiry, delayed handshake installation, invalid future starts and fresh authentication. The live CRL test gave the verifier a six-second limit and the revoked sender 60 seconds, maintaining continuous UDP traffic. Delivery stopped 5.291 seconds after publication in the release run and 5.366 seconds under sanitizers. Renewal failed for the revoked identity, the long-lived sender had not expired, and the other client still forwarded packets. Separate standalone initiator and responder cases each stopped at a three-second policy while their counterpart had 60 seconds. The first simultaneous-expiry harness assertion was refined because one endpoint can correctly close first and cause its peer to fail on UDP closure. Successful active renewal still passed the periodic real-TUN lab. Evidence is retained under docs/evidence/security-review-followup/hard-lifetime.

Bounds apply after an updated CRL is atomically published to a configured verifier and use its monotonic clock. CRL distribution delay is outside that local bound, and immediate containment still requires stopping affected sessions. Independent reassessment and specialist review remain pending. Original review reports and unrelated untracked files were preserved.

### Independent hard-lifetime reassessment received

On 2026-12-05 the owner supplied Claude's report for db5f1ed, concluding that
the hard-lifetime revocation gap is resolved after reported execution of ten
CTest groups, five namespace cases and the exhaustion boundary test. The
reviewed commit matches the remediation branch. Its verdict remains conditional
on specialist review and operator acceptance. The monotonic-clock bound and
possible suspend-related wall-clock extension are recorded explicitly.
This documentation update changes no source behavior and required no new
application test run. All supplied reports remain unchanged.

### Suspend-aware session expiry, 2026-12-06

On fix/security-review-followup, session and DTLS deadlines now use a shared
Linux CLOCK_BOOTTIME adapter. Hub idle, renewal and retry scheduling use that
clock too. Linux suspended time therefore counts toward hard key age. Clock
read failure aborts instead of selecting a weaker fallback. DTLS waits are
capped at 100 ms, and the existing packet-path checks reject expired keys
after waking. The protocol and key derivation are unchanged.

Eleven release and eleven ASan/UBSan CTest groups passed, as did all five
baseline groups. New clock tests verify native selection/conversion, a
one-hour simulated advance and fail-closed error handling. A test-only
preload helper advances CLOCK_BOOTTIME by 60 seconds in one selected process,
without changing host clocks or suspending the host. The three-node real-TUN
revocation lab delivered 48 datagrams before the advance and none after the
simulated resume; the verifier retired the revoked session, rejected renewed
authentication and recovered the other client's connectivity. Standalone
initiator and responder each exited with the expected lifetime error about
0.10 seconds after resume while traffic was active. Normal CRL-enabled
periodic renewal also passed. Public evidence is retained under
docs/evidence/security-review-followup/suspend; full local reports remain
under cmake-build-m9-release/suspend-*-report.

Physical suspend/resume, hypervisor pause and snapshot rollback are not
claimed as tested. VM C and the three-VM hub test were deferred at the owner's
request. No new privileged VM test was performed. M9 remains open for final
specialist review and explicit residual-risk disposition. README styling,
M4 evidence, original reviewer reports and unrelated untracked files remain
unchanged. This entry accompanies the scoped suspend-expiry commit.

### Three-VM hub preparation, 2026-12-06

The owner prepared VM C from A with a new MAC, hostname, machine ID and SSH
host keys, then approved the three-VM deployment test. Readiness checks found
three distinct machine IDs, working SSH/TUN/build dependencies and no loaded
KryptaLink services. Checkpoint 0999902 was transferred from a tracked Git
archive, excluding unrelated untracked files. All three GCC release builds
passed eleven CTest groups and produced byte-identical product binaries.

Added bounded console runner test_secure_hub_vm.py and unprivileged credential
helper prepare_secure_hub_vm.py. Each VM generated its own private key; only
public material was relayed. Full-chain CRLs, certificate/key matches, pins
and generated configurations validated on all three. The disposable issuer
key was removed after signing. The runner prepares fixed traffic, renewal,
client-stop/reconnect, wrong-pin rejection, restoration and cleanup phases.
No general-purpose root command channel is provided.

The privileged phases await the owner's sudo console launch because each VM
requires a password. Detailed settings and actual preparation results are in
docs/VM_HUB_ACCEPTANCE_LOG.md. No deployment pass is claimed yet. The original
M4/M7 evidence and unrelated untracked files were preserved. No GitHub push
was performed. This entry accompanies the scoped VM-test preparation commit.

### Three-VM hub acceptance completed, 2026-12-06

After the owner launched all three sudo console runners, the fixed coordinator
flags completed every phase of the approved lab. Product checkpoint 0999902
and runner checkpoint cacd25c were used. A was the hub at 192.168.56.101;
B and C were clients at .102 and .103 with distinct certificates, session IDs,
port pairs and tunnel addresses. All services ran under dedicated non-root
UIDs with empty capability sets and NoNewPrivs=1 in the packaged sandbox.

All four initial directions passed 10/10 ordinary and 1/1 maximum-MTU pings.
The renewal samples received 249/250 (A to C), 248/250 (B to A) and 249/250
(C to A). Over the complete coordinated run the hub logged 14 authentications
for B and 19 for C, matching each client. Four generic DTLS handshake failures
(one on B, three on C) recovered; no hard/idle expiry event was logged. Their
precise cause was not diagnosed, and the observed loss/retries are recorded as
availability evidence. No zero-loss renewal claim is made.

Stopping B left A/C traffic lossless at 120/120 each. B reconnected and passed
10/10 plus the MTU sample. An intentionally wrong hub pin on B produced the
explicit fingerprint-mismatch error, no authentication and zero sent/delivered
records for that invocation. A/C again received 120/120 each. Restoring the
correct pin recovered B with another lossless ordinary/MTU sample.

Every runner reported PASS. Final SSH checks confirmed units not-found, no
kl9vm0 or test UDP sockets, and removal of temporary accounts and /opt copies.
Original disposable peer keys were deleted on each VM after public evidence
collection; the CA signing key had already been removed. Source/builds,
public certificates and reports remain. M4 and M7 evidence was preserved.

Public results are retained in docs/evidence/m9-hub-vm-2026-12-06, with a
machine-readable summary. README status/capabilities now reflect actual hub
VM verification while preserving its ASCII architecture and milestone list.
Roadmap, release checks and security-review status were updated. M9 remains
open for final specialist review and explicit residual-risk disposition;
approving this test did not accept release risks. No GitHub push was performed.
This entry accompanies the scoped acceptance-evidence commit.

### PR checks and actionable diagnostic review, 2026-12-06

Read-only GitHub checks found PR #1 open as a draft at 6228920. All five jobs
passed: GCC/Clang baseline and secure builds plus sanitizers/fuzzing. No review
comment, PR edit, push or merge was performed.

Investigating the generic DTLS errors found a concrete diagnostic gap. A real
unprivileged loopback test against a closed UDP port reproduced only "DTLS
handshake failed" on the previous binary. The new session_io regression failed
there as expected. The implementation now preserves errno immediately after
SSL I/O and reports SSL_ERROR_SYSCALL with the socket code, instead of relying
solely on the OpenSSL error queue. Confirmation failures use the same diagnostic
path. Existing OpenSSL details and timeout classifications are retained; key,
verification, retry and wire-protocol behavior are unchanged.

All twelve release and ASan/UBSan CTest groups passed after the final source
edit. The regression verifies ECONNREFUSED for a closed peer and bounded timeout
for a bound, silent peer. A CRL-enabled real-TUN namespace lab with ten-second
renewal passed 250/250 pings and three authentication events per client without
handshake failures. Public results and the prior-head CI snapshot are retained
under docs/evidence/security-review-followup/session-io. No new privileged VM
test was run, and no diagnosis of the four historical VM errors is claimed.

Prepared docs/FINAL_REVIEW_PROMPT.md and docs/RELEASE_ACCEPTANCE.md so a reviewer
can assess the final checkpoint and the operator can explicitly decide on the
actual residual risks. All approval/acceptance fields remain pending. This
follow-up is not an independent specialist security verdict. M9 remains open.
Original reports, M4 evidence, README styling and unrelated untracked files
were preserved. This entry accompanies the scoped diagnostic-review commit.
