#!/usr/bin/env python3
"""Real unprivileged UDP/DTLS failures must retain their diagnostic category."""
import errno
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

probe = str(Path(sys.argv[1]).resolve())
if not shutil.which("openssl"):
    raise SystemExit("Required test dependency missing: openssl")


def command(*arguments):
    result = subprocess.run(arguments, capture_output=True, text=True, timeout=20)
    if result.returncode:
        raise RuntimeError(result.stderr)
    return result.stdout


with tempfile.TemporaryDirectory(prefix="kryptalink-session-io-") as directory:
    root = Path(directory)
    certificate, key = root / "peer.pem", root / "peer.key"
    # Only used to load local credentials; neither failure case authenticates a peer.
    command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
            "-subj", "/CN=KryptaLink-IO-test", "-keyout", str(key), "-out", str(certificate))

    def run_probe(remote_port):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as local:
            local.bind(("127.0.0.1", 0))
            local_port = local.getsockname()[1]
        return subprocess.run([probe, "peer", "initiator", "127.0.0.1", str(local_port),
            "127.0.0.1", str(remote_port), str(certificate), str(certificate), str(key), "0" * 64],
            text=True, capture_output=True, timeout=15, env=dict(os.environ, LC_ALL="C"))

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as remote:
        remote.bind(("127.0.0.1", 0))
        closed_port = remote.getsockname()[1]
    result = run_probe(closed_port)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "DTLS handshake failed" in result.stderr, result.stderr
    assert "SSL_ERROR_SYSCALL" in result.stderr and f"errno={errno.ECONNREFUSED}" in result.stderr, result.stderr
    print("PASS: closed UDP peer reports SSL_ERROR_SYSCALL and ECONNREFUSED", flush=True)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as remote:
        remote.bind(("127.0.0.1", 0))  # Bound but silent: no ICMP port-unreachable reply.
        started = time.monotonic()
        result = run_probe(remote.getsockname()[1])
        elapsed = time.monotonic() - started
    assert result.returncode == 1 and "timed out" in result.stderr, result.stdout + result.stderr
    assert "SSL_ERROR_SYSCALL" not in result.stderr, result.stderr
    assert elapsed < 13, f"handshake deadline not enforced: {elapsed} seconds"
    print("PASS: silent UDP peer retains bounded timeout classification", flush=True)
