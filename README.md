# KryptaLink

KryptaLink is a C++20 project building a point-to-point IPv4 VPN over Linux
TUN and UDP. Its first release targets two statically configured Linux peers.

**Project status.** M0 through M6 are complete. M7 is in progress. The
`secure-tunnel` command authenticates the peer with mutual DTLS and uses the
resulting directional keys for AES-256-GCM packet protection. The forwarding
path passed automated loopback tests and a real-TUN test between two isolated
Linux network namespaces in WSL. Encrypted operation across separate VMs
remains unverified.

## Milestones

| Milestone | Status | Outcome |
|---|---|---|
| M0 · Foundation | Complete | CMake builds, compiler warnings, and CI |
| M1 · System primitives | Complete | Owned descriptors and reliable TUN and UDP handling |
| M2 · Packet protocol | Complete | Versioned frames with strict parsing |
| M3 · UDP transport | Complete | Connected UDP exchange and graceful shutdown |
| M4 · Cleartext tunnel | Complete | Bidirectional IPv4 forwarding verified on two Ubuntu VMs |
| M5 · Authenticated sessions | Complete | Peer certificate authentication and directional key agreement demonstrated between VMs |
| M6 · Encrypted data plane | Complete | Bidirectional encrypted IPv4 through real TUN devices, with tamper and replay rejection |
| M7 · Configuration and operations | In progress | Peer config files and validation are implemented. Operational setup and diagnostics remain. |
| M8 · Multi-client server | Planned | Concurrent peers with isolated sessions |
| M9 · v1.0 release hardening | Planned | Fuzzing, performance checks, packaging, and security review |

See the [full roadmap](ROADMAP.md) and [development log](docs/DEVELOPMENT_LOG.md)
for acceptance criteria and validation evidence.

## Build and test

Use Linux with a C++20 GCC or Clang compiler. The secure build requires
CMake 3.18 or newer and the OpenSSL 3.0 or newer development package.
[CMake OpenSSL support](https://cmake.org/cmake/help/latest/module/FindOpenSSL.html)

```bash
cmake -S . -B build -DKRYPTALINK_BUILD_DATA_PLANE=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

The default build provides the legacy M4 `tunnel` command, which forwards
cleartext IPv4. Use `secure-tunnel` for M6 experiments. It uses a dedicated UDP
port for DTLS and another for encrypted data. Configure its TUN MTU to 1384
bytes. Real TUN operation requires Linux networking privileges.

## Protocol and lab guides

- [Frame format and encrypted records](docs/PROTOCOL.md)
- [Tunnel architecture, secure CLI, and peer configuration](docs/TUNNEL.md)
- [VirtualBox setup](docs/VM_SETUP_VIRTUALBOX.md)
- [Two-VM test plan](docs/VM_TESTING.md)
- [M4 cleartext acceptance evidence](docs/VM_ACCEPTANCE_LOG.md)

## License

KryptaLink is licensed under the MIT License.
