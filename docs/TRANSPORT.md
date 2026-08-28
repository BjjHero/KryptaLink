# KryptaLink UDP Transport

This document describes the M3 single-peer UDP transport runtime. It connects
the versioned frame protocol to a real UDP socket, classifies received traffic,
and dispatches valid frames. It does not yet forward TUN packets or provide
cryptographic security.

## Point-to-point model

Each `UdpTransport` binds one local UDP port and connects its socket to one
statically configured IPv4 peer. A connected UDP socket provides two useful
properties for the first VPN topology:

- Sending no longer requires a destination on every call.
- The kernel delivers received datagrams only from the configured peer address
  and port.

This is peer filtering, not peer authentication. Source addresses can be
spoofed in some network environments, and cryptographic identity checks are not
introduced until M5.

## Send path

```text
VpnFrame
   |
   v
serializeFrame()
   |
   v
one bounded UDP datagram
   |
   v
configured peer
```

`sendFrame()` first applies every M2 serialization rule. It then sends the
complete encoded frame and increments the sent-frame counter only after a
successful full-datagram send.

## Receive path

```text
connected UDP socket
   |
   v
truncation/size check
   |
   v
parseFrame()
   |
   +--> valid frame ------> frame handler
   |
   +--> malformed frame --> diagnostic handler
```

Linux `MSG_TRUNC` reporting is used so the transport learns the original
datagram length even when its fixed buffer is too small. An oversized datagram
is rejected before parsing; only a complete datagram no larger than the M2
limit reaches `parseFrame()`.

## Receive events

| Event | Meaning | Runtime behavior |
|---|---|---|
| `Frame` | A complete, structurally valid KryptaLink frame | Delivered to the frame handler |
| `Timeout` | The positive polling interval expired | Counted and polling continues |
| `Interrupted` | The receive system call returned `EINTR` | Counted and polling continues |
| `MalformedFrame` | M2 parsing rejected the datagram | Counted and optionally diagnosed |
| `OversizedDatagram` | The UDP datagram exceeded the frame buffer | Counted and optionally diagnosed |

Unexpected socket failures remain `std::system_error` exceptions and leave the
run loop. They are not hidden as routine traffic events.

## Graceful shutdown

The default receive poll interval is 100 milliseconds. `run()` checks its
atomic stop request and optional external stop predicate between polls. A zero
or negative transport timeout is rejected because an unbounded receive could
prevent shutdown from completing.

The CLI installs lightweight `SIGINT` and `SIGTERM` handlers. These handlers set
a signal-safe flag; normal code observes it after the current receive poll,
leaves the loop, and prints final counters. No allocation, logging, or socket
operation occurs inside the signal handler.

## Diagnostics and counters

The transport exposes a snapshot containing:

- Frames sent and received
- Malformed frames
- Oversized datagrams
- Receive timeouts
- Interrupted receives

Malformed input details are available to a diagnostic callback but never reach
the application frame handler.

## M3 demonstration ports

The temporary command-line demonstration uses fixed ports so both connected
peers can identify each other:

| Role | Local port | Configured peer port |
|---|---:|---:|
| Server | 51820 | 51821 |
| Client | 51821 | 51820 |

Run the server:

```bash
./build/kryptalink server 127.0.0.1
```

Run the client in another terminal:

```bash
./build/kryptalink client 127.0.0.1
```

The client sends one `Data` frame. The server validates and echoes that frame,
and the client requires the response to match every field and payload byte.

## Security and scope limitations

- Connected UDP filtering is not cryptographic authentication.
- Session IDs and sequence numbers are carried but not trusted or enforced.
- Traffic is cleartext and can be observed or modified on the network.
- There is no retransmission, congestion control, or packet ordering layer.
- TUN forwarding and routing are introduced at M4.
- Peer configuration moves out of fixed demo arguments in M7.
