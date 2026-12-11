# Independent security review scope

The v1.0 release gate requires an independent review of the final source checkpoint. Record the reviewer, reviewed commit, date, findings, remediation commits and verification before closing M9.

Review the DTLS certificate validation and pinning, directional key derivation and confirmation in `src/secure_session.cpp`. Assess nonce uniqueness, packet limits, authenticated headers, replay windows and key retirement in `src/encrypted_data.cpp` and `src/peer_router.cpp`.

Review multi-client route authorization, endpoint/session isolation, asynchronous handshake ownership, cancellation and reconnect in `src/secure_hub.cpp`. Review privileged TUN preparation, failure rollback, teardown, account boundaries and service sandbox settings in `scripts/kryptalink-tun` and `packaging/*.service`.

Use `docs/PROTOCOL.md`, `docs/MULTI_CLIENT.md`, `docs/TUNNEL.md`, `docs/VM_SECURE_ACCEPTANCE_LOG.md` and `docs/RELEASE_CHECKS.md` as supporting evidence. The two-VM record covers checkpoint `010efba`. Later multi-client behavior was exercised in local isolated Linux namespaces. Fuzzing was bounded, and the distribution OpenSSL library lacked sanitizer instrumentation. The end-to-end throughput sample used a paced workload.

M9 is deferred, including final review of the release checkpoint. Resolve
findings or explicitly document accepted residual risks before making a
production security claim. See the
[release checks](RELEASE_CHECKS.md#portfolio-closeout) for the closeout status.
