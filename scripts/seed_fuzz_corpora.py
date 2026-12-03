#!/usr/bin/env python3
"""Create minimal public seeds in a new build-local corpus directory."""
import argparse
from pathlib import Path
import struct

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path)
args = parser.parse_args()
args.directory.mkdir(parents=True, exist_ok=False)
for name in ("frames", "records", "handshake"):
    (args.directory / name).mkdir()
header = b"KRTL" + bytes((1, 1)) + struct.pack("!HQQHH", 0, 7, 1, 4, 0)
(args.directory / "frames/valid").write_bytes(header + b"test")
(args.directory / "frames/truncated").write_bytes(header[:15])
(args.directory / "records/payload").write_bytes(bytes.fromhex("4500001800000000401100000a4d00020a4d000100000000"))
(args.directory / "handshake/pin").write_bytes(b"a" * 64)
# DTLS 1.2 ClientHello: X25519, RSA signatures and the configured GCM cipher.
extensions = bytes.fromhex("000a00040002001d000d0006000408040401")
body = bytes.fromhex("fefd") + bytes(32) + b"\x00\x00\x00\x02\xc0\x2f\x01\x00"
body += struct.pack("!H", len(extensions)) + extensions
handshake = b"\x01" + len(body).to_bytes(3, "big") + bytes(5) + len(body).to_bytes(3, "big")
record = bytes.fromhex("16fefd0000000000000000") + struct.pack("!H", len(handshake + body))
(args.directory / "handshake/client-hello").write_bytes(record + handshake + body)
