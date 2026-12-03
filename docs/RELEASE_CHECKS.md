# Release checks

On 2026-12-03 the GCC 15.2 optimized build and Clang 21.1.8 ASan/UBSan build each passed all eight CTest groups on Ubuntu 26.04 in WSL with OpenSSL 3.5.5. The sanitized real-TUN labs passed two-peer encrypted forwarding, multi-client traffic, expiry, certificate isolation and reconnect. The hub systemd template passed start, active restart, stop and failed-start cleanup with a dedicated non-root account.

| Fuzz target | Executions in 31 seconds | Coverage scope |
|---|---:|---|
| Frames | 588,548 | IPv4 validation, frame parsing and serialization |
| Records | 88,183 | Record opening, round trips, tamper and replay checks |
| Handshake | 124,918 | In-memory DTLS server input and certificate pin parsing |

All three campaigns exited successfully. The DTLS target uses the distribution OpenSSL binary and a single handshake step. Its internal library code lacks sanitizer instrumentation. These bounded runs leave deeper handshake states and longer campaigns open for review.

The optimized record benchmark processed 100,000 payloads of 1,200 bytes at 2,729.6 Mbit/s, averaging 3.517 microseconds per seal/open pair and 8,976 KiB peak process RSS. This measures the in-memory record layer. End-to-end throughput remains unmeasured. The two-VM acceptance run recorded mean ordinary-ping RTTs of 2.413 and 2.740 ms and zero packet loss in both directions.

Two separately staged archives from the same optimized build compared byte-for-byte equal before the final documentation edits. Independent clean-build reproducibility and the final documentation-inclusive archive remain to be verified.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKRYPTALINK_BUILD_DATA_PLANE=ON -DKRYPTALINK_BUILD_BENCHMARK=ON
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
./build/kryptalink_record_benchmark
bash scripts/package_release.sh build build/kryptalink-linux.tar.gz
```

The dependency inventory included Ubuntu packages libssl3t64 3.5.5-1ubuntu3.7, libc6 2.43-2ubuntu2.7 and libstdc++6 16-20260322-1ubuntu1. The two VMs used OpenSSL 3.0.13. The secure build requires OpenSSL 3.0 or later. The scanner packages and Ubuntu OVAL feed were downloaded. Evaluation did not run and vulnerability status remains unknown. Follow [Canonical's OVAL evaluation instructions](https://documentation.ubuntu.com/security/security-updates/oval/) on the target distribution. Review applicable findings and obtain an independent protocol and security review before a v1.0 release.
