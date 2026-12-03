# Encrypted two-VM acceptance

Date: 2026-12-03. Tested source checkpoint: `010efba`.

The owner approved SSH, source transfer, builds, test credentials, a dedicated
test account, systemd lifecycle, TUN and UDP operations, and cleanup. Sudo
passwords were entered only in the VM consoles. Each VM ran the bounded
`scripts/test_secure_tun_vm.py` runner; coordinator flags only trigger its fixed
start, traffic and stop operations. No arbitrary root command channel is opened.

| Setting | VM A | VM B |
|---|---|---|
| Hostname | krypta-a | krypta-b |
| SSH account | user | userb |
| Underlay | 192.168.56.101 | 192.168.56.102 |
| Tunnel | 10.77.0.1/30 | 10.77.0.2/30 |
| Role | initiator | responder |
| OS / compiler | Ubuntu 24.04 / GCC 13.3.0 | Ubuntu 24.04 / GCC 13.3.0 |
| OpenSSL | 3.0.13 | 3.0.13 |
| Control / data UDP ports | 51821 / 51820 | 51821 / 51820 |
| Session ID / MTU | 7 / 1384 | 7 / 1384 |

Both fresh secure builds used warnings as errors and passed all six CTest
groups. Fresh test keys were generated on their respective VMs and only public
CSRs and certificates were exchanged. No private key was copied to the host.
Both services ran under a temporary dedicated non-root account, with all
capability sets empty and `NoNewPrivs=1`, using the packaged systemd sandbox.
Only executable/config paths and the test account were adapted in the unit.

The initial `/run` installation failed with `203/EXEC`: both VMs mount `/run`
as `noexec`. The runner now uses a temporary root-owned executable directory
under `/opt`, and leaves the mount options unchanged. The initial failure is
retained in each service log as well as in local first-attempt reports.

Each direction passed 10/10 ordinary ICMP requests and 1/1 1384-byte IPv4 request
with fragmentation disabled, with zero loss. On both peers the final counters
were `tun_read=22`, `frames_sent=22`, `frames_received=22`, `tun_written=22`,
`dropped_tun=0`, and `dropped_peer=0`.

- VM A: [traffic](evidence/m7-vm-2026-12-03/a/traffic.txt),
  [process restrictions](evidence/m7-vm-2026-12-03/a/status.txt),
  [service log](evidence/m7-vm-2026-12-03/a/service.log),
  [result](evidence/m7-vm-2026-12-03/a/result.txt).
- VM B: [traffic](evidence/m7-vm-2026-12-03/b/traffic.txt),
  [process restrictions](evidence/m7-vm-2026-12-03/b/status.txt),
  [service log](evidence/m7-vm-2026-12-03/b/service.log),
  [result](evidence/m7-vm-2026-12-03/b/result.txt).

Both services stopped normally. Both TUNs, their connected routes, UDP sockets,
runtime units, temporary service accounts, executable directories and runtime
credential copies were removed. Final SSH reads confirmed `LoadState=not-found`,
no `kl7vm0`, and no sockets on either UDP port. Disposable original private keys
were deleted after evidence collection. Public certificates, source/builds and
reports remain for reproduction. All M4 evidence was left untouched.

This validates the encrypted two-peer M6/M7 deployment. Multi-client M8 behavior
requires its own tests; this record makes no release security-review claim.
