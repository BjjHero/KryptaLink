"""Exercise the M5 probe through a localhost UDP relay with test credentials."""

import argparse
import socket
import subprocess
import time
from contextlib import closing


LOOPBACK = "127.0.0.1"
SUCCESS = "DTLS peer authenticated and directional key confirmed."


def udp_socket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((LOOPBACK, 0))
    return sock


def peer_command(probe, role, endpoint, relay, ca, cert, key, pin):
    return [probe, "peer", role, endpoint[0], str(endpoint[1]), relay[0],
            str(relay[1]), ca, cert, key, pin]


def terminate(process):
    if process.poll() is None:
        process.kill()
    process.communicate(timeout=2)


def corrupt_protected_handshake(payload):
    # An epoch greater than zero identifies the protected Finished record.
    # A DTLS datagram can carry several records, including ChangeCipherSpec.
    offset = 0
    while offset + 13 <= len(payload):
        length = int.from_bytes(payload[offset + 11:offset + 13], "big")
        end = offset + 13 + length
        if end > len(payload):
            break
        epoch = int.from_bytes(payload[offset + 3:offset + 5], "big")
        if payload[offset] == 22 and epoch > 0 and length > 0:
            return payload[:end - 1] + bytes([payload[end - 1] ^ 1]) + payload[end:]
        offset = end
    return payload


def run(args, relay, initiator, responder, *, tamper=False):
    relay_address = relay.getsockname()
    server = peer_command(args.probe, "responder", responder, relay_address,
                          args.ca, args.responder_cert, args.responder_key,
                          args.initiator_pin)
    client = peer_command(args.probe, "initiator", initiator, relay_address,
                          args.ca, args.initiator_cert, args.initiator_key,
                          args.responder_pin)
    recorded = []
    with subprocess.Popen(server, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True) as server_process:
        with subprocess.Popen(client, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True) as client_process:
            try:
                first_client_datagram = not tamper
                duplicate_sent = False
                corrupted = False
                deadline = time.monotonic() + 17
                relay.settimeout(0.1)
                while time.monotonic() < deadline:
                    if client_process.poll() is not None and server_process.poll() is not None:
                        break
                    try:
                        payload, source = relay.recvfrom(65535)
                    except socket.timeout:
                        continue
                    if source == initiator:
                        if tamper:
                            modified = corrupt_protected_handshake(payload)
                            corrupted |= modified != payload
                            relay.sendto(modified, responder)
                            continue
                        if first_client_datagram:
                            first_client_datagram = False
                            continue
                        recorded.append(payload)
                        relay.sendto(payload, responder)
                        if not duplicate_sent:
                            relay.sendto(payload, responder)
                            duplicate_sent = True
                    elif source == responder:
                        relay.sendto(payload, initiator)
                for peer, process in (("initiator", client_process), ("responder", server_process)):
                    output, _ = process.communicate(timeout=1)
                    if tamper:
                        if process.returncode != 1 or SUCCESS in output:
                            raise RuntimeError(f"{peer} accepted a modified Finished record: {output}")
                        continue
                    if process.returncode != 0 or SUCCESS not in output:
                        raise RuntimeError(f"{peer} failed after datagram loss/duplication: {output}")
                if tamper:
                    if not corrupted:
                        raise RuntimeError("relay never saw a protected handshake record to modify")
                    print("Neither peer established a session after Finished record tampering.")
                    return
                if not duplicate_sent or len(recorded) < 2:
                    raise RuntimeError("relay did not exercise both impairment paths")
            finally:
                terminate(client_process)
                terminate(server_process)
    print("Both peers confirmed keys after a dropped datagram and a duplicate.")

    # Reuse the same tuple. The previous initiator's datagrams must not
    # authenticate against the fresh responder's new handshake state.
    with subprocess.Popen(server, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True) as process:
        try:
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                relay.sendto(recorded[0], responder)
                try:
                    _, source = relay.recvfrom(65535)
                    if source == responder:
                        break
                except socket.timeout:
                    continue
            else:
                raise RuntimeError("fresh responder did not answer the old initial datagram")
            for payload in recorded[1:]:
                relay.sendto(payload, responder)
            output, _ = process.communicate(timeout=12)
            if process.returncode != 1 or SUCCESS in output:
                raise RuntimeError(f"fresh responder did not reject stale traffic: {output}")
        finally:
            terminate(process)
    print("A fresh responder rejected the previous initiator's datagrams.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("probe", "ca", "initiator_cert", "initiator_key", "responder_pin",
                  "responder_cert", "responder_key", "initiator_pin"):
        parser.add_argument(field)
    args = parser.parse_args()
    for tamper in (False, True):
        with closing(udp_socket()) as relay:
            with closing(udp_socket()) as initiator, closing(udp_socket()) as responder:
                initiator_address = initiator.getsockname()
                responder_address = responder.getsockname()
            run(args, relay, initiator_address, responder_address, tamper=tamper)


if __name__ == "__main__":
    main()
