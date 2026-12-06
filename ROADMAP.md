# KryptaLink Roadmap

KryptaLink's first release target is a secure, point-to-point IPv4 tunnel
between two statically configured Linux peers. Each milestone must include its
tests and documentation; correctness and security work are not deferred until
the end.

## M0 - Project foundation

**Status:** Complete

- Keep generated build artifacts out of version control.
- Provide reproducible CMake configure, build, and test commands.
- Build reusable core code separately from the command-line executable.
- Enable strict compiler warnings.
- Run builds and tests in Linux CI.

**Done when:** a clean checkout configures, builds, and passes its tests on a
supported Linux toolchain without relying on checked-in generated files.

## M1 - Safe system primitives

**Status:** Complete

- Make `TunDevice` a move-only RAII owner of its descriptor.
- Validate interface names and preserve useful system errors.
- Add socket timeouts and interruption-aware error handling.
- Test ownership, moves, and expected failure paths.

**Done when:** TUN and UDP resources cannot leak or be accidentally copied, and
their success and failure behavior is covered by automated tests.

## M2 - VPN packet protocol

**Status:** Complete

- Define a versioned binary frame containing message type, flags, session ID,
  sequence number, payload length, and payload.
- Implement bounded serialization and parsing.
- Enforce MTU and payload limits.
- Reject truncated, oversized, unsupported, and otherwise malformed frames.

**Done when:** valid frames round-trip exactly and malformed frames are rejected
by deterministic unit tests.

## M3 - UDP transport runtime

**Status:** Complete

- Introduce peer and transport abstractions.
- Add packet dispatch, receive timeouts, and graceful shutdown.
- Report actionable transport errors and useful diagnostic context.
- Exercise the runtime over loopback without requiring elevated privileges.

**Done when:** two local peers can exchange framed packets reliably and stop
cleanly under automated integration tests.

## M4 - Cleartext point-to-point tunnel

**Status:** Complete

- Forward IP packets from TUN to UDP and from UDP back to TUN.
- Configure interface addresses, routes, peer endpoints, and MTU.
- Provide repeatable setup and teardown scripts.
- Verify bidirectional ICMP and payload traffic between isolated peers.

**Approval gate:** before running this milestone's privileged integration test,
ask the project owner for approval to use Linux or WSL network namespaces,
`/dev/net/tun`, routes, and the required `CAP_NET_ADMIN` or `sudo` access.

**Gate result:** approved and passed on two Ubuntu 24.04 VirtualBox VMs on
2026-09-10. See `docs/VM_ACCEPTANCE_LOG.md` for the complete evidence.

**Done when:** traffic crosses both directions through two TUN interfaces and
all privileged test resources are removed even after failure.

## M5 - Authenticated secure sessions

**Status:** Complete. DTLS 1.2 authentication and directional key agreement
were demonstrated between the two VMs. The reusable interface and fault tests
are documented in
[`docs/DEVELOPMENT_LOG.md`](docs/DEVELOPMENT_LOG.md#m5---authenticated-secure-sessions).

- Use a maintained cryptographic library; do not implement primitives locally.
- Authenticate peer identities and exchange ephemeral X25519 keys.
- Derive transcript-bound, directional session keys with HKDF-SHA256.
- Define handshake states, timeouts, failure behavior, and rekeying boundaries.

**Done when:** matching peers derive distinct directional keys, while unknown,
modified, replayed, or incomplete handshakes fail closed in automated tests.

## M6 - Encrypted data plane

**Status:** Complete. Real-TUN namespace acceptance and the encrypted
two-VM deployment at `010efba` passed. See `docs/VM_SECURE_ACCEPTANCE_LOG.md`.

- Protect every data packet with an AEAD construction such as
  ChaCha20-Poly1305 or AES-256-GCM.
- Guarantee nonce uniqueness and authenticate the protocol header.
- Enforce monotonically increasing sequence numbers and a bounded replay window.
- Test tampering, replay, reordering, loss, and session rollover.

**Done when:** the namespace tunnel passes encrypted traffic and rejects
modified or replayed packets without delivering them to TUN.

## M7 - Configuration and operations

**Status:** Complete. Peer configuration, validation, JSON diagnostics, and
packaged setup and teardown are available. The installed helper and
capability-free encrypted forwarding passed the isolated Linux namespace lab.
The real systemd lifecycle passed in WSL, and the encrypted two-VM deployment
passed with non-root, capability-free forwarding and verified cleanup.

- Add configuration for interfaces, addresses, peers, keys, endpoints, and MTU.
- Add structured logging, signal handling, and clean shutdown.
- Document least-privilege operation and safe key-file permissions.
- Package setup, validation, and teardown commands.

**Done when:** an operator can configure, run, diagnose, and stop two peers from
documented commands without changing source code.

## M8 - Multi-client server

**Status:** Complete for a static IPv4 hub with up to 32 configured clients.
Independent sessions, exact host routes, source authorization, idle expiry,
retry and reconnect passed eight CTest groups and a three-node real-TUN
namespace lab. Direct client-to-client forwarding is denied. The hub systemd lifecycle passed in WSL. A multi-VM hub deployment remains unverified.

- Maintain an isolated session and replay state for each authorized peer.
- Route tunnel traffic to the correct peer.
- Expire inactive sessions and replace sessions safely.
- Test concurrent peers, reconnects, and hostile cross-peer traffic.

**Done when:** multiple peers can exchange authorized traffic concurrently
without state or routing leakage.

## M9 - v1.0 release hardening

**Status:** In progress. See [release checks](docs/RELEASE_CHECKS.md) for measured results and outstanding release gates.

Suspend-aware expiry now uses Linux CLOCK_BOOTTIME and passed controlled
clock-advance regressions in isolated real-TUN namespaces. Physical suspend
and a three-VM hub deployment remain unverified. VM C preparation and the
three-VM test are deferred; final specialist review and residual-risk
disposition remain open. See [review status](docs/SECURITY_REVIEW.md).

Update, 2026-12-06: VM C is prepared and the owner approved the three-VM test.
All three fresh checkpoint builds passed eleven CTest groups. The bounded
deployment runner awaits sudo console launch; see the
[hub acceptance record](docs/VM_HUB_ACCEPTANCE_LOG.md). Deployment results
remain pending.

- Run address and undefined-behavior sanitizers.
- Fuzz frame and handshake parsers.
- Scan dependencies and document supported versions.
- Measure throughput, latency, memory use, and packet-loss behavior.
- Produce reproducible packages and complete operator documentation.
- Obtain an external protocol and security review before making production
  security claims.

**Done when:** all release checks pass and remaining risks are explicitly
documented.

## Initial scope

- Linux only
- IPv4 over UDP
- Static point-to-point configuration before multi-client support
- Command-line service without a GUI
- Vetted cryptographic library for all primitives

## Deferred until after v1.0

- Windows, macOS, and mobile clients
- IPv6
- GUI management
- NAT traversal and relay infrastructure
- Dynamic peer discovery
- High availability
- Automatic key distribution
