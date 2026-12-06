# Release checks

On 2026-12-03 the GCC 15.2 optimized build and Clang 21.1.8 ASan/UBSan build each passed all eight CTest groups on Ubuntu 26.04 in WSL with OpenSSL 3.5.5. The sanitized real-TUN labs passed two-peer encrypted forwarding, multi-client traffic, expiry, certificate isolation and reconnect. The hub systemd template passed start, active restart, stop and failed-start cleanup with a dedicated non-root account.

| Fuzz target | Executions in 31 seconds | Coverage scope |
|---|---:|---|
| Frames | 588,548 | IPv4 validation, frame parsing and serialization |
| Records | 88,183 | Record opening, round trips, tamper and replay checks |
| Handshake | 124,918 | In-memory DTLS server input and certificate pin parsing |

All three campaigns exited successfully. The DTLS target uses the distribution OpenSSL binary and a single handshake step. Its internal library code lacks sanitizer instrumentation. These bounded runs leave deeper handshake states and longer campaigns open for review.

The optimized record benchmark processed 100,000 payloads of 1,200 bytes at 2,729.6 Mbit/s, averaging 3.517 microseconds per seal/open pair and 8,976 KiB peak process RSS. This measures the in-memory record layer. A full TUN/UDP/encryption namespace measurement delivered 5,000 of 5,000 1,000-byte UDP payloads with zero loss over a 1.1396-second receive window, giving 35.10 Mbit/s at the paced test load. This load-limited sample does not establish maximum capacity. The public measurement is retained in evidence/m9-2026-12-03/network-benchmark.json. The two-VM acceptance run recorded mean ordinary-ping RTTs of 2.413 and 2.740 ms and zero packet loss in both directions.

An independent clean GCC release build produced a byte-identical executable. Archives staged from the two build trees also compared byte-for-byte equal. The final documentation-inclusive archives are regenerated and compared after recording these results.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKRYPTALINK_BUILD_DATA_PLANE=ON -DKRYPTALINK_BUILD_BENCHMARK=ON
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
./build/kryptalink_record_benchmark
bash scripts/package_release.sh build build/kryptalink-linux.tar.gz
```

The dependency inventory included Ubuntu packages libssl3t64 3.5.5-1ubuntu3.7, libc6 2.43-2ubuntu2.7 and libstdc++6 16-20260322-1ubuntu1. The two VMs used OpenSSL 3.0.13. The secure build requires OpenSSL 3.0 or later. OpenSCAP 1.4.3 evaluated the downloaded Canonical Ubuntu 26.04 USN OVAL feed successfully. Of 659 definitions, 642 evaluated false and 17 true. One true definition identifies the operating system, leaving 16 applicable security notices for the wider WSL environment. All evaluated OpenSSL and GNU C Library notice definitions were false. The retained dependency-summary.json lists applicable notices and selected runtime-library checks. This assessment covers published patch definitions in the downloaded feed. The VM package inventories require a separate distribution-specific scan. The compressed feed SHA-256 was bd3c99aa51975540c8481e1672ef50d449467d104fae0b8ed7528b34e5b15a53. Applicable environment findings remain unresolved. Follow [Canonical's OVAL evaluation instructions](https://documentation.ubuntu.com/security/security-updates/oval/) on the target distribution. Review applicable findings and obtain an independent protocol and security review before a v1.0 release.

## Post-update verification

After the owner updated all three environments, WSL passed all eight sanitizer groups and both VMs passed their six M7 groups. WSL OpenSSL packages are now 3.5.5-1ubuntu3.8. VM OpenSSL development packages are 3.0.13-0ubuntu3.18.

A fresh OpenSCAP WSL evaluation returned no applicable USN patch notices. Each VM package manifest was evaluated against Canonical's Ubuntu 24.04 OCI definitions, producing six applicable Linux kernel notices. Both VMs still run 6.8.0-138-generic and have 6.8.0-151 installed with a reboot-required marker. Reboot and rescan are pending. Retained older kernel packages may continue to match package-level definitions after reboot and must be assessed separately. Public counts and definition IDs are retained under evidence/m9-2026-12-03/post-update.

## Post-reboot verification

Both VMs now run 6.8.0-151-generic with no reboot-required marker. Each VM passed all six M7 CTest groups after reboot. The active kernel meets the fixed-version thresholds for USN-8729-1, USN-8817-1, USN-8903-1, USN-8917-1, USN-9022-1 and USN-9173-1. Version 6.8.0-138 kernel packages remain installed as a bootable fallback and retain the six package-level findings. Removing those packages requires an operator decision. WSL has 658 false definitions and one operating-system identification result. Each VM manifest has 1,724 false definitions and six true patch definitions, with no error or unknown results. The earlier JSON count summaries were regenerated to correct a PowerShell automatic-variable collision. Independent protocol and security review remains outstanding.

## Post-cleanup advisory results

Both VMs run 6.8.0-151-generic. The owner purged the old 6.8.0-138 images, modules and headers. Package audits are clean and the old module directories are gone. Fresh package inventories from both VMs were evaluated against the downloaded Canonical Ubuntu 24.04 USN OCI feed. Each evaluation returned 1,730 false definitions, zero true patch definitions, zero errors and zero unknown results. WSL returned 658 false definitions and one operating-system identification result, with no applicable patch notice. Public summaries are retained under evidence/m9-2026-12-03/post-cleanup. These findings cover the downloaded USN feed and collected package versions.

The independent protocol and security review is the remaining M9 release requirement. Its scope and required evidence are documented in [SECURITY_REVIEW.md](SECURITY_REVIEW.md).

## Three-VM hub verification, 2026-12-06

Three fresh GCC release builds of 0999902 on Ubuntu 24.04 each passed all
eleven CTest groups and produced identical product binaries. The approved
systemd/TUN lab passed two concurrent clients, bidirectional maximum-MTU
traffic, repeated renewal, independent client stop/reconnect, wrong-pin
rejection, recovery and complete temporary-resource cleanup. Each service
used a dedicated non-root account with empty capabilities and NoNewPrivs=1.

Initial traffic, reconnect, restoration and healthy-peer isolation samples
were lossless. The longer renewal samples received 249/250, 248/250 and
249/250 replies. Four generic DTLS handshake failures recovered; no hard/idle
session expiry was logged. These availability observations are retained and
are not represented as a lossless renewal result. See the
[hub acceptance record](VM_HUB_ACCEPTANCE_LOG.md) and
[public evidence](evidence/m9-hub-vm-2026-12-06/summary.json).

Final specialist review and explicit operator residual-risk disposition remain
open. This deployment verification does not close M9 or approve production use.

## Local diagnostic follow-up

The SSL I/O diagnostic follow-up passed all twelve release and ASan/UBSan
groups, including closed-UDP-peer and silent-peer regressions. A CRL-enabled
ten-second renewal namespace sample delivered 250/250 pings without handshake
failures in that run. It was not redeployed on the VMs. The historical VM
errors still lack sufficient detail for a definitive diagnosis. Evidence is
retained under evidence/security-review-followup/session-io.

PR #1's five CI jobs passed at 6228920; that result does not cover subsequent
local changes. Final review can use [the handoff prompt](FINAL_REVIEW_PROMPT.md).
The [operator risk-decision record](RELEASE_ACCEPTANCE.md) remains a draft,
with no acceptance inferred from tests or review preparation.
