# KryptaLink Protocol

This document defines the KryptaLink version-1 frame used inside one UDP
datagram. It describes framing only. At M2, frames are not encrypted,
authenticated, replay-protected, or connected to a TUN interface.

## Goals

- Identify KryptaLink traffic before deeper processing.
- Parse every integer consistently across different machines.
- Reject malformed or unsupported input before allocating large buffers.
- Carry enough session and ordering metadata for later security milestones.
- Leave protocol evolution explicit through a version and reserved field.

## Version-1 frame

All multi-byte integers use network byte order (most-significant byte first).
One UDP datagram contains exactly one complete KryptaLink frame.

| Offset | Size | Field | Version-1 rule |
|---:|---:|---|---|
| 0 | 4 | Magic | ASCII `KRTL` |
| 4 | 1 | Version | Must equal `1` |
| 5 | 1 | Message type | Must be a supported value below |
| 6 | 2 | Flags | Must be zero in version 1 |
| 8 | 8 | Session ID | Unsigned 64-bit session identifier |
| 16 | 8 | Sequence | Unsigned 64-bit packet sequence number |
| 24 | 2 | Payload length | Number of bytes after the header |
| 26 | 2 | Reserved | Must be zero |
| 28 | Variable | Payload | At most 1400 bytes |

The fixed header is 28 bytes. The maximum payload is 1400 bytes, producing a
maximum version-1 frame of 1428 bytes. This fits below a typical 1500-byte
Ethernet MTU after the outer IPv4 and UDP headers and retains some room for the
authenticated-encryption overhead introduced later.

## Message types

| Value | Name | Intended use |
|---:|---|---|
| 1 | Data | Carries a tunneled IP packet or its later encrypted form |
| 2 | Handshake initiation | Begins authenticated session establishment |
| 3 | Handshake response | Responds to session establishment |
| 4 | Keepalive | Maintains peer and NAT state without application data |

M2 validates these numeric values but does not yet enforce message-specific
payload rules. Those rules will be added with the transport and handshake state
machines that understand their context.

## Parser rejection rules

The parser rejects a datagram when any of these conditions is true:

1. It is shorter than the 28-byte header.
2. It is larger than the 1428-byte frame limit.
3. Its magic is not `KRTL`.
4. Its version or message type is unsupported.
5. It sets an unknown flag.
6. Its reserved field is nonzero.
7. Its declared payload exceeds 1400 bytes.
8. Its declared payload length differs from the bytes actually present.

Each failure produces a specific `FrameErrorCode`. Callers can count or log
categories without parsing human-readable error text.

## Example

A data frame with session ID `0x0102030405060708`, sequence
`0x1112131415161718`, and payload `AA BB` is encoded as:

```text
4B 52 54 4C  01 01 00 00
01 02 03 04  05 06 07 08
11 12 13 14  15 16 17 18
00 02 00 00  AA BB
```

The framing layer does not trust these fields. Cryptographic authentication in
M5 and M6 will bind the header and payload so an attacker cannot change them
without detection.

## Compatibility policy

- Version 1 rejects all unknown flags and nonzero reserved bits.
- A semantic or binary-incompatible change requires a new protocol version.
- New message types may be introduced only with documented processing rules.
- Unsupported inputs fail closed; the parser does not guess or downgrade.
