# Three-VM hub acceptance

Preparation date: 2026-12-06. Product checkpoint: `0999902`.
Status: prepared; privileged deployment and traffic phases have not run yet.

The owner explicitly approved source transfer, builds, temporary accounts,
fresh credentials, systemd/TUN operations, UDP 51820-51823 and cleanup on all
three VMs. Sudo requires console password entry. The bounded runner accepts
only fixed phase flags, never shell commands. M4 evidence is untouched.

| Setting | A (hub) | B (client) | C (client) |
|---|---|---|---|
| SSH account | user | userb | user |
| Underlay IPv4 | 192.168.56.101 | 192.168.56.102 | 192.168.56.103 |
| Hostname | krypta-a | krypta-b | krypta-c |
| Tunnel IPv4 | 10.77.0.1/24 | 10.77.0.2/24 | 10.77.0.3/24 |
| Control/data UDP | both pairs | 51821/51820 | 51823/51822 |
| Session ID | 11 and 12 | 11 | 12 |

All three are Ubuntu 24.04 with running kernel 6.8.0-151-generic and distinct
machine IDs. Each fresh GCC release build enabled the data plane, session
probe and warnings-as-errors, and passed all eleven CTest groups. The three
product binaries have identical SHA-256:
`1d927a3ac385f6ae96a115bc94e19f1344796fc3b92dec3bca5b167344204da7`.

Every VM generated its own private key. Only CSRs, certificates, pins and CRLs
were exchanged. The temporary CA signing key was deleted on A after issuance.
Local validation confirmed full-chain CRLs, certificate/key agreement, the
node's fingerprint and the generated hub config on all three VMs. Credentials
are disposable and expire after one day; they must not be reused for deployment.

The console runner `scripts/test_secure_hub_vm.py` uses a temporary root-owned
installation under /opt because these VMs mount /run noexec. It adapts the
packaged hub service to a dedicated temporary account and kl9vm0. It refuses
occupied ports, an existing test unit/TUN, overlapping tunnel routes or an
existing report. It retains public logs under
`/run/kryptalink-hub-vm-report-0999902-1` and removes runtime units, owned TUNs,
temporary accounts and the /opt installation after completion or Ctrl+C.

Planned coordinated phases:

1. Authenticate both clients; verify UID, empty capabilities and NoNewPrivs.
2. Concurrent bidirectional ordinary and maximum-MTU traffic, requiring zero
   loss in the short initial samples.
3. Repeated ten-second renewal under continuous traffic, requiring three or
   more authenticated sessions per peer. Hard age is 60 seconds.
4. Stop B while A and C keep exchanging traffic; reconnect B and verify traffic.
5. Restart B with an intentionally wrong hub pin; require the explicit
   fingerprint-mismatch error and no B authentication while A/C keep forwarding.
6. Restore B's correct pin and verify recovery, then stop and check cleanup.

Long traffic samples spanning key cutover require at least 90% replies to
detect starvation while allowing the documented in-flight cutover drops.
Actual packet counts/loss must be reported from retained ping output; passing
the threshold is not a zero-loss claim. These phases do not replace the local
namespace tests for forged packet sources and cross-client route authorization.

The source/build directory on each VM is `~/kryptalink-hub-0999902`. Coordinator
flags live in `vm-control/attempt-1`. Before sudo launch, the runner's SHA-256
matched on all three VMs:
`f9d629bfae74453dc479f37bd985ab340b8095964e91d223973a3e98c9869dff`.

No three-VM deployment pass or M9 completion is claimed by this preparation.
