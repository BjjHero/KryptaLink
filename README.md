# KryptaLink

KryptaLink is a low-level VPN and secure networking project built from scratch in modern C++. Its objective is to implement a secure end-to-end communication tunnel using a Linux TUN virtual network interface, a custom UDP transport layer, and modern cryptographic protocols.

The current implementation provides a tested cleartext point-to-point IPv4
tunnel over Linux TUN and UDP. Future milestones introduce authenticated
sessions, encrypted packet transport, configuration, and multi-client support.

---

## Architecture

KryptaLink follows a layered architecture inspired by modern VPN implementations. Network packets are captured from a Linux TUN interface, processed by the VPN protocol, encrypted, transported over UDP, and reconstructed on the remote endpoint.

```text
                +-----------------------+
                |    User Application   |
                +-----------+-----------+
                            |
                       IP Packets
                            |
                    Linux Networking
                            |
                +-----------v-----------+
                |      TUN Interface    |  ✓ Implemented
                +-----------+-----------+
                            |
                    Packet Processing    (Implemented)
                            |
                    Encryption Layer     (Planned)
                  (AES-GCM / ChaCha20)
                            |
                    UDP Transport Layer  (Implemented)
                            |
                  ======== Internet ========
                            |
                    UDP Transport Layer  (Implemented)
                            |
                    Decryption Layer     (Planned)
                            |
                +-----------v-----------+
                |      TUN Interface    |
                +-----------+-----------+
                            |
                       IP Packets
                            |
                +-----------v-----------+
                |    User Application   |
                +-----------------------+
```

---

## Current Capabilities

- Linux TUN virtual network interface
- Modular UDP socket abstraction
- UDP client/server communication
- Bidirectional cleartext IPv4 packet forwarding through TUN
- Modern C++20 codebase
- Layered networking architecture
- RAII-based resource management
- Automated system-primitive and UDP loopback tests

---

## Roadmap

- [x] Linux TUN interface
- [x] UDP socket abstraction
- [x] UDP transport layer
- [x] VPN packet framing
- [x] IP packet forwarding
- [ ] Authenticated encryption (AES-256-GCM)
- [ ] X25519 key exchange
- [ ] HKDF session key derivation
- [ ] Replay protection
- [ ] Multi-client support
- [ ] Configuration system
- [ ] Logging
- [x] Unit testing
- [x] Continuous Integration (GitHub Actions)

---

## Project Structure

```text
KryptaLink
├── .github/workflows
│   └── ci.yml
├── include
│   ├── ipv4_packet.hpp
│   ├── packet_device.hpp
│   ├── tun.hpp
│   ├── tunnel_runtime.hpp
│   ├── udp_socket.hpp
│   ├── udp_endpoint.hpp
│   ├── udp_transport.hpp
│   ├── unique_fd.hpp
│   └── vpn_frame.hpp
│
├── docs
│   ├── DEVELOPMENT_LOG.md
│   ├── PROTOCOL.md
│   ├── TRANSPORT.md
│   ├── TUNNEL.md
│   ├── VM_ACCEPTANCE_LOG.md
│   ├── VM_SETUP_VIRTUALBOX.md
│   └── VM_TESTING.md
│
├── src
│   ├── ipv4_packet.cpp
│   ├── main.cpp
│   ├── tun.cpp
│   ├── tunnel_runtime.cpp
│   ├── udp_socket.cpp
│   ├── udp_transport.cpp
│   └── vpn_frame.cpp
│
├── tests
│   ├── system_primitives_tests.cpp
│   ├── tunnel_runtime_tests.cpp
│   ├── udp_transport_tests.cpp
│   └── vpn_frame_tests.cpp
├── scripts
│   └── configure_tun.sh
├── CMakeLists.txt
├── ROADMAP.md
└── README.md
```

## Documentation

For a plain-language explanation of each completed milestone, its design
decisions, tests, and rollback point, see
[the development log](docs/DEVELOPMENT_LOG.md).

For the M4 privileged acceptance environment, follow the documented
[VirtualBox VM setup](docs/VM_SETUP_VIRTUALBOX.md) and then the
[two-VM tunnel test plan](docs/VM_TESTING.md).
The completed run and its exact evidence are in the
[M4 acceptance record](docs/VM_ACCEPTANCE_LOG.md).

---

## Build

### Requirements

- Linux
- CMake 3.16+
- GCC or Clang with C++20 support

### Build Instructions

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
```

Run the baseline test suite:

```bash
ctest --test-dir build --output-on-failure
```

---

## Current Test

Run the server:

```bash
./kryptalink server
```

Run the client:

```bash
./kryptalink client 127.0.0.1
```

Example output:

```text
Sent framed datagram (50 bytes).
Peer replied: Hello from KryptaLink!
```

---

## Design Goals

- Modern C++20
- Modular architecture
- Clear separation between networking, protocol, and cryptography
- RAII and resource-safe programming
- Production-quality code style
- Comprehensive documentation
- Extensible VPN protocol implementation

---

## License

This project is licensed under the MIT License.
