# Static multi-client hub (M8)

`secure-hub` connects one Linux TUN to up to 32 explicitly authorized peers.
Each peer has a distinct certificate pin, tunnel IPv4 address, session ID,
control port and data port. Handshakes run independently; one unavailable or
unauthorized client does not block the other clients' data path.

The hub routes outbound packets by their exact destination address. Inbound
packets must authenticate under that endpoint's key, have that client's
configured source address, and target the hub's configured tunnel address.
Direct client-to-client forwarding, subnets behind clients, broadcast,
multicast, automatic discovery and NAT traversal are outside this mode's scope.
No host-wide forwarding or firewall changes are needed for hub-to-client traffic.

Each peer owns independent AEAD sequence and replay state. Idle expiry destroys
its keys; a fresh mutually authenticated handshake installs a new key pair and
replay window. Unknown routes and inactive sessions drop packets. There is no
plaintext buffering during authentication or reconnect, so traffic sent during
those gaps can be lost. Invalid/replayed/spoofed input never refreshes a session.
The sender's packet limit also retires its session before any nonce reuse.

## Configuration

Install the secure build using the [M7 operator runbook](TUNNEL.md#packaged-least-privilege-operation-m7).
Use the installed `hub.conf.example` on the server and
`hub-client.conf.example` on each client. All seven scalar settings are required:

```ini
tun_name=hub0
local_ip=192.168.56.101
tunnel_ip=10.77.0.1
ca=ca.pem
certificate=hub.pem
private_key=hub.key
idle_timeout_seconds=300
peer=responder,192.168.56.102,51821,51820,11,10.77.0.2,CLIENT_A_PIN
peer=responder,192.168.56.103,51823,51822,12,10.77.0.3,CLIENT_B_PIN
```

Replace each pin with the other peer's 64 hexadecimal SHA-256 fingerprint.
`peer` fields are role, underlay IP, control port, data port, session ID,
authorized tunnel IP and certificate pin. The two ports for each pair must
match at both endpoints and must not overlap any other pair on the hub.
Clients can share an underlay IP if their port pairs differ. Each client must
have its own certificate and private key. Relative credential paths resolve
against the config directory. Files are capped at 16 KiB. Duplicate scalar
fields, duplicate routes, pins, ports or session IDs are rejected.

Client A uses its own credentials and the hub's pin:

```ini
tun_name=client0
local_ip=192.168.56.102
tunnel_ip=10.77.0.2
ca=ca.pem
certificate=client-a.pem
private_key=client-a.key
idle_timeout_seconds=300
peer=initiator,192.168.56.101,51821,51820,11,10.77.0.1,HUB_PIN
```

Use the same idle timeout at both ends (1-86400 seconds). An idle session is
re-authenticated automatically; failed handshakes use per-peer exponential backoff starting at one second, doubling to a 60-second cap, with up to one second of jitter inside that cap. Successful authentication resets the backoff.

Set optional `max_session_age_seconds` to 2-86400 seconds, default 300, to
bound the lifetime of authenticated keys. Traffic and failed renewal attempts
cannot extend this deadline. Age starts when the handshake is launched, which
also bounds in-flight handshakes that loaded a CRL before its replacement.
Initiators renew at the earlier of half this hard lifetime or the optional
`rekey_interval_seconds` setting (1-86400 seconds, default 300).
Existing seven-setting configurations use the default. Initiators also request
renewal after half of their sending packet budget. Responders keep a bounded
handshake worker listening while the existing data session remains active.
A successful handshake replaces the keys and replay state together. A failed
renewal leaves the current session active only until hard-age expiry, idle
expiry or packet exhaustion. After hard expiry, data fails closed until a
fresh authenticated handshake succeeds.
A quiet active-responder listener timeout restarts the listener immediately.

If a responder exhausts its sending budget first, forwarding in that direction
pauses until the initiator's next scheduled successful renewal. Choose the
interval for the expected traffic rate. Both endpoints must run the updated
secure-hub mode, including one-peer clients. The standalone secure-tunnel mode
retains explicit operator restart behavior. In-flight packets can be dropped
during key cutover because old keys are retired immediately. Stop requests
cancel pending handshakes at approximately 100-ms poll intervals.

Set optional `crl=revocations.pem` to enforce signed, current CRLs for every
issuer in the peer chain. Relative paths resolve against the configuration
directory. The current bundle is loaded for each handshake, including renewal.
Missing, malformed, revoked, expired or unverifiable CRL material prevents new
authentication. Use the same CRL policy on clients and hub. Immediate revocation
also requires stopping affected active sessions. See the CRL maintenance and
incident-response procedures in TUNNEL.md.

## Foreground or systemd operation

Prepare a persistent owned TUN before dropping privileges. Set its address to
match `tunnel_ip`, with a prefix that routes the configured peer tunnel IPs
through this TUN. A lab hub uses `10.77.0.1/24`, client A `10.77.0.2/24`, and
client B `10.77.0.3/24`; all use MTU 1384. Avoid overlapping host routes.

```bash
kryptalink check-hub-config /etc/kryptalink/hub0/hub.conf
sudo /usr/local/libexec/kryptalink-tun up hub0 10.77.0.1/24 kryptalink
sudo -u kryptalink /usr/local/bin/kryptalink secure-hub --config /etc/kryptalink/hub0/hub.conf
# After stopping the foreground process:
sudo /usr/local/libexec/kryptalink-tun down hub0
```

For packaged operation put `hub.conf` and the credentials in
`/etc/kryptalink/hub0`, with the ownership and private-key modes documented in
M7. Set `TUN_ADDRESS=10.77.0.1/24` in its root-owned `network.env`. The config
TUN name, directory name and service instance must agree. Start the hub first,
then each client (also using the hub unit, with a one-peer initiator config).

```bash
sudo systemctl daemon-reload
sudo systemctl start kryptalink-hub@hub0
sudo journalctl -u kryptalink-hub@hub0 -o cat
sudo systemctl stop kryptalink-hub@hub0
```

Runtime events are JSON lines: `hub_started`, `peer_authenticated`,
`peer_expired`, `peer_handshake_failed`, `peer_transport_failed`, and
`hub_stopped`. Peer indices start at zero in config order. Shutdown totals
report records sent, IP packets delivered, and rejected packets. Config/startup
errors are written to stderr. A running service can have no authenticated
peers; use `peer_authenticated` and actual traffic to confirm connectivity.

## Acceptance

The unprivileged `peer_router` tests cover independent sequences/replay windows,
cross-peer ciphertext, source spoofing, wrong destinations, unknown routes,
key replacement, old-key rejection and deterministic idle expiry. The
`hub_config` tests cover validation without credentials or networking.

Run the real three-node lab without host-root privileges:

```bash
unshare --user --map-root-user --net --mount --fork \
  python3 scripts/test_secure_hub_namespaces.py ./build/kryptalink ./build/hub-report
```

The lab uses disposable namespaces, a bridge and three real TUNs, strips all
runtime capabilities, and retains public logs. It exercises concurrent clients,
bidirectional maximum-MTU traffic, idle expiry, fresh sessions, cross-client
certificate rejection and reconnect while the other client keeps forwarding.
Temporary credentials and namespace processes are removed. The earlier
[two-VM acceptance](VM_SECURE_ACCEPTANCE_LOG.md) covers the two-peer mode;
it is not a three-VM acceptance claim. The hub service also passed start, active restart, stop and failed-start cleanup in WSL with one configured peer per instance.

The later [three-VM acceptance](VM_HUB_ACCEPTANCE_LOG.md) at 0999902 covers
two concurrent clients, maximum-MTU traffic, repeated renewal, independent
client stop/reconnect, wrong-hub-pin rejection and service cleanup. Renewal
samples observed 0.4–0.8% loss and recovered handshake failures. Both healthy
directions remained lossless in the client-stop and wrong-pin isolation samples.

For a live revocation regression, run the namespace lab with `--revoke-active`.
It gives the verifier a six-second lifetime and the revoked sender a 60-second
lifetime. The sender keeps transmitting after a revoked CRL is published, so
the test verifies verifier-side expiry under continuous traffic. The default
300-second policy bounds old-session authorization after an updated CRL is
published to that verifier. Immediate revocation still requires explicit stop.

Hub deadlines, idle expiry, retry and renewal scheduling use suspend-aware
Linux `CLOCK_BOOTTIME`. An expired pre-suspend session is rejected on the next
data operation after resume, and fresh authentication is required. A clock-read
failure aborts the hub. Hypervisor pause or snapshot rollback is outside this
Linux-suspend guarantee.

For a controlled suspend regression, add `--suspend-shim
./build/libkryptalink_test_suspend_clock.so` to `--revoke-active` or
`--standalone-lifetime` (with either `--lifetime-role`). The test-only preload
helper advances only the selected process's boot clock by 60 seconds. Other
processes and host clocks are unchanged. The helper is built only for tests and
is never installed. This simulation plus the native clock-selection unit test
does not claim a physical suspend/resume test.
