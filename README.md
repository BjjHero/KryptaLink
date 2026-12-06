# KryptaLink

KryptaLink is a low-level VPN and secure networking project built from
scratch in modern C++. It connects statically configured Linux peers
through TUN interfaces and carries IPv4 packets over UDP.

**Current status:** M0–M8 are complete. The secure tunnel authenticates peers
with mutual DTLS 1.2,
encrypts packets with AES-256-GCM, and rejects replays. It passed bidirectional
traffic and rejection tests through real TUN devices in isolated WSL network
namespaces. The encrypted two-peer service also passed on two Ubuntu VMs.
The static hub passed both a three-node namespace lab and a three-VM deployment
with two concurrent clients, renewal, reconnect and certificate-pin rejection.
Continuous renewal samples on the VMs observed 0.4–0.8% packet loss.

---

## Architecture

Each peer authenticates the other on a separate UDP control port. Mutual
certificate verification and ephemeral X25519 establish a session. HKDF-SHA256
derives separate send and receive keys for the data path below.

```text
                +-----------------------+
                |    User Application   |
                +-----------+-----------+
                            |
                       IPv4 Packets
                            |
                +-----------v-----------+
                |      TUN Interface    |
                +-----------+-----------+
                            |
                  IPv4 Packet Validation
                            |
                  AES-256-GCM Encryption
                            |
                  ====== UDP Network ======
                            |
                  Authentication, Decryption
                    and Replay Protection
                            |
                  IPv4 Packet Validation
                            |
                +-----------v-----------+
                |      Remote TUN       |
                +-----------+-----------+
                            |
                +-----------v-----------+
                |  Remote Application   |
                +-----------------------+
```

The data path is bidirectional. The encrypted TUN MTU is 1384 bytes.

---

## Current Capabilities

- Linux TUN and connected UDP transport
- Versioned frames with strict validation and bidirectional IPv4 forwarding
- Mutual DTLS authentication with pinned peer certificates
- Ephemeral X25519, HKDF-SHA256, and separate directional keys
- AES-256-GCM packet protection and a 64-packet replay window
- Peer configuration files, a `check-config` command, and optional JSON logs
- Packaged TUN setup and teardown, with capability-free service operation
- Static multi-client sessions, automatic hub renewal and suspend-aware key expiry
- Optional complete-chain CRL enforcement during authentication
- Automated CTest coverage and a real-TUN namespace test

---

## Roadmap

- [x] M0 · Project foundation and CI
- [x] M1 · Safe TUN and UDP resource handling
- [x] M2 · VPN packet framing
- [x] M3 · Connected UDP transport
- [x] M4 · Cleartext IPv4 tunnel, verified across two Ubuntu VMs
- [x] M5 · Authenticated sessions and directional key derivation
- [x] M6 · Encrypted data plane and replay protection, verified in Linux namespaces
- [x] M7 · Configuration and operations, with packaged least-privilege setup verified in Linux namespaces
- [x] M8 · Static multi-client hub with isolated sessions and reconnect
- [ ] M9 · Release hardening. Dependency scans, environment remediation and three-VM hub acceptance are complete. Final protocol review and operator risk disposition remain open.

See the [multi-client setup guide](docs/MULTI_CLIENT.md), [encrypted VM acceptance record](docs/VM_SECURE_ACCEPTANCE_LOG.md), [three-VM hub acceptance](docs/VM_HUB_ACCEPTANCE_LOG.md), [release checks](docs/RELEASE_CHECKS.md), [full roadmap](ROADMAP.md) and [development log](docs/DEVELOPMENT_LOG.md).

---

## Project Structure

```text
KryptaLink/
├── include/       # Public interfaces for TUN, UDP, frames, sessions, and encryption
├── src/           # CLI, networking, DTLS, and encrypted forwarding
├── docs/          # Protocol, setup guides, and milestone evidence
├── tests/         # Unit, integration, and handshake fault tests
├── scripts/       # TUN setup and real-TUN namespace testing
├── .github/       # Continuous integration workflow
├── CMakeLists.txt
├── ROADMAP.md
└── README.md
```

---

## Build

### Requirements

- Linux and GCC or Clang with C++20 support
- CMake 3.16+ for the baseline build
- CMake 3.18+ and OpenSSL 3.0+ development headers for the secure build

### Build Instructions

```bash
cmake -S . -B build -DKRYPTALINK_BUILD_DATA_PLANE=ON
cmake --build build --parallel
```

Omit `-DKRYPTALINK_BUILD_DATA_PLANE=ON` in a fresh build directory for the
baseline build. The legacy `tunnel` command forwards cleartext IPv4.

---

## Current Test

Run the automated test suite after building:

```bash
ctest --test-dir build --output-on-failure
```

To exercise the encrypted path with two real TUN devices in disposable Linux
network namespaces, follow the [test prerequisites](docs/DEVELOPMENT_LOG.md#m6-namespace-acceptance)
and run:

```bash
bash scripts/test_secure_tun_namespaces.sh ./build/kryptalink
```

For manual peer setup and JSON diagnostics, use the
[secure tunnel runbook](docs/TUNNEL.md#peer-configuration-m7).
For installation and service operation, see
[packaged least-privilege operation](docs/TUNNEL.md#packaged-least-privilege-operation-m7).

---

## Design Goals

- Modern C++20 with clear resource ownership
- Modular networking, framing, authentication, and packet protection
- Explicit packet-size limits, strict parsing, and fail-closed authentication
- Reproducible tests and documented operation

---

## License

This project is licensed under the MIT License.
