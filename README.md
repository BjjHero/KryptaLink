# KryptaLink
KryptaLink is a low-level VPN and secure networking project built from scratch. It implements a TUN-based virtual network interface, encrypted UDP transport, and modern cryptographic primitives to create a secure end-to-end communication tunnel between client and server.

## Architecture

KryptaLink follows a layered design inspired by modern VPN implementations. IP packets are intercepted through a Linux TUN interface, encrypted using authenticated cryptography, transported over UDP, and reconstructed on the remote endpoint.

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
                |      TUN Interface    |
                +-----------+-----------+
                            |
                    Packet Processing
                            |
                    Encryption Layer
                  (AES-GCM / ChaCha20)
                            |
                    Secure UDP Transport
                            |
                  ======== Internet ========
                            |
                    Secure UDP Transport
                            |
                    Decryption Layer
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
## Roadmap

- [x] Linux TUN interface
- [ ] UDP transport layer
- [ ] Packet serialization
- [ ] Authenticated encryption
- [ ] Secure key exchange
- [ ] Session management
- [ ] Replay protection
- [ ] Multi-client support
- [ ] Routing
- [ ] Configuration system
- [ ] Logging
- [ ] Unit testing

## Project Structure

```
KryptaLink
├── include
│   ├── crypto.hpp
│   ├── packet.hpp
│   ├── tun.hpp
│   └── udp_socket.hpp
│
├── src
│   ├── crypto.cpp
│   ├── packet.cpp
│   ├── tun.cpp
│   └── udp_socket.cpp
│
├── docs
├── tests
└── CMakeLists.txt
```
