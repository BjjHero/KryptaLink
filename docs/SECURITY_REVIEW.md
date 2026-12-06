# Independent security review scope

The v1.0 release gate requires an independent review of the final source checkpoint. Record the reviewer, reviewed commit, date, findings, remediation commits and verification before closing M9.

Review the DTLS certificate validation and pinning, directional key derivation and confirmation in `src/secure_session.cpp`. Assess nonce uniqueness, packet limits, authenticated headers, replay windows and key retirement in `src/encrypted_data.cpp` and `src/peer_router.cpp`.

Review multi-client route authorization, endpoint/session isolation, asynchronous handshake ownership, cancellation and reconnect in `src/secure_hub.cpp`. Review privileged TUN preparation, failure rollback, teardown, account boundaries and service sandbox settings in `scripts/kryptalink-tun` and `packaging/*.service`.

Use `docs/PROTOCOL.md`, `docs/MULTI_CLIENT.md`, `docs/TUNNEL.md`, `docs/VM_SECURE_ACCEPTANCE_LOG.md` and `docs/RELEASE_CHECKS.md` as supporting evidence. The two-VM record covers checkpoint `010efba`. Later multi-client behavior was exercised in local isolated Linux namespaces. Fuzzing was bounded, and the distribution OpenSSL library lacked sanitizer instrumentation. The end-to-end throughput sample used a paced workload.

The review outcome is pending. Resolve findings or explicitly document accepted residual risks before making a production security claim.

## Claude report follow-up

The supplied `SECURITY_REVIEW_REPORT.md` describes inspection at `ff26a68` and
explicitly states that it did not execute builds or tests. Its validation table
therefore refers to prior project evidence. The subsequent post-cleanup USN
evaluations supersede its dependency counts.

- The replay-slot claim is contradicted by `EncryptedData::open`, which calls
  `markAccepted` only after successful tag verification.
- Zero HKDF salt is explicitly supported by RFC 5869 section 2.2. Replacing it
  with a fixed nonzero string would change derived keys and interoperability.
  A protocol change needs a cryptographic justification and versioning plan.
- Both configuration parsers trim values after splitting at `=`.
- The monotonic handshake deadline remains a bound when the relative DTLS
  retransmission timer changes. The shorter wait is selected.
- Updated hub responders accept fresh handshakes while active. Initiators
  renew on a configurable timer and after half their sending packet budget.
  Responder-first exhaustion may pause delivery until scheduled renewal succeeds.
  Cutover retires old keys immediately and may drop in-flight packets. Both ends
  must use updated hub mode. Standalone tunnels retain explicit restart behavior.
- Handshake failures now use per-peer exponential backoff with jitter, capped
  at 60 seconds and reset after successful authentication.
- Optional `crl` configuration now enforces complete-chain CRL verification
  during handshakes and renewal. The bundle cannot add trust anchors or prompt
  for passwords. Existing sessions still require explicit stop for immediate
  revocation. CRL distribution, renewal and certificate lifetime remain operator
  responsibilities. Automatic OCSP checking remains unimplemented.

The HKDF reference is [RFC 5869 section 2.2](https://www.rfc-editor.org/rfc/rfc5869.html#section-2.2).
The original reviewer report is retained as supplied. M9 remains open pending
verification of remediation, resolution or explicit acceptance of rekey and
revocation-policy limitations, and specialist protocol/cryptographic review.

## Follow-up report assessment, 2026-12-05

The supplied SECURITY_REVIEW_FOLLOWUP_REPORT.md reviews 2c68067 through code inspection and existing test evidence. Its footer confirms that it did not dynamically execute tests. It resolves several original findings but does not constitute final specialist approval or operator acceptance.

Its stated 300-second bound on existing-session revocation is incorrect. Failed renewal leaves the current protection object installed, and valid traffic refreshes the idle deadline. The configured renewal interval schedules authentication attempts but does not impose a hard lifetime on the old session. A revoked active peer can therefore continue beyond the interval until explicit stop, inactivity or packet exhaustion. The incident-response runbook already requires explicit stop for immediate revocation. A hard maximum authenticated-session lifetime and a live revocation-under-continuous-traffic regression should be considered before accepting a bounded revocation-latency claim.

The report should be corrected and reassessed before release acceptance. Specialist cryptographic/protocol review and explicit operator disposition of the accurate residual risks remain open. Both supplied reports are retained unchanged.

## Hard-lifetime remediation after the follow-up assessment

The above latency correction describes checkpoint 2c68067. Updated hub and
standalone secure modes now enforce max_session_age_seconds, default 300 and
configurable from 2 to 86400. The hard deadline is based on handshake start,
including in-flight validation, and is independent of idle traffic. Failed
renewal does not extend it. Hub renewal is scheduled by half the hard lifetime
or the configured interval, whichever is earlier. Standalone mode exits at
expiry and requires restart. Configuring CRLs remains necessary for revoked
certificates to fail new authentication. Operator publication and local
installation of updated CRLs are prerequisites to a revocation-latency bound.

The verifier-side live regression uses a six-second policy while the revoked
sender stays active with a 60-second policy, and confirms delivery stops
within the verifier deadline despite continuous traffic. Independent review
of this remediation and residual-risk acceptance remain pending.

## Hard-lifetime reassessment received, 2026-12-05

The supplied SECURITY_REVIEW_HARD_LIFETIME_REPORT.md reviewed full commit
db5f1ed209eae73bfa9b45f5e750c127e5dd25cc on fix/security-review-followup.
It reports independent WSL execution of all ten CTest groups, five namespace
integration cases and the actual packet-exhaustion boundary test. The reviewer
concludes that the continuous-traffic revocation-latency gap is fully resolved.
This closes that implementation finding at the reviewed checkpoint.

The bound uses the verifier's monotonic clock after an updated CRL reaches
its configured bundle. Suspend behavior can extend elapsed wall-clock time
and must be included in operator acceptance. A 300-second policy must not be
presented as an unconditional wall-clock guarantee across suspend/resume.
Immediate revocation continues to require explicit stop.

The report retains conditional release readiness. Specialist assessment of
the cryptographic/protocol composition and explicit operator acceptance of
residual deployment and availability risks remain outstanding. No acceptance
has been inferred from receiving the report. The original reports are preserved
unchanged. M9 remains open.

## Suspend-aware expiry remediation, 2026-12-06

The suspend limitation above applies to the reviewed db5f1ed checkpoint.
Session age, hub idle/renewal/retry deadlines and DTLS handshake/confirmation
timeouts now use Linux CLOCK_BOOTTIME. This clock includes Linux suspend time
without using the adjustable realtime clock. Read failure throws and aborts
the affected operation; there is no fallback. DTLS poll waits are capped at
100 ms, and packet paths check expiry after waking before admitting old keys.
Linux documents the distinction in [clock_gettime(2)](https://man7.org/linux/man-pages/man2/clock_gettime.2.html).

All eleven release and ASan/UBSan groups passed. The clock unit test checks
native CLOCK_BOOTTIME selection and conversion, a one-hour simulated advance,
and read failure. Real-TUN regressions advanced only the verifier's boot clock
by 60 seconds with a test-only preload helper: revoked-client delivery stopped
before the simulated resume timestamp, the non-revoked client recovered, and
both standalone roles exited approximately 0.10 seconds after resume. Normal
CRL-enabled periodic renewal also passed. Evidence summaries are retained in
docs/evidence/security-review-followup/suspend/.

These are controlled clock-advance tests, not physical host suspend/resume.
Hypervisor pause, snapshot rollback and migration are separate unverified
conditions. The three-VM hub test is deferred at the owner's request pending
VM C. Specialist review of the final checkpoint and explicit residual-risk
disposition remain open; this remediation does not close M9.

## Three-VM hub evidence received, 2026-12-06

The owner subsequently prepared VM C, approved the new privileged lab and
launched its bounded console runners. The three-VM deployment at 0999902
passed concurrent two-client traffic, maximum-MTU packets, repeated renewal,
client stop/reconnect, wrong hub-pin rejection, restored authentication and
least-privilege service cleanup. Each VM passed eleven CTest groups. See
[VM_HUB_ACCEPTANCE_LOG.md](VM_HUB_ACCEPTANCE_LOG.md) for retained evidence.

The earlier residual risk of no multi-VM hub verification is superseded for
these scenarios at this checkpoint. This was a bounded test, not a long soak
or general fault-injection campaign. Renewal samples lost 0.4–0.8% of pings.
Four generic DTLS handshake failures on the clients recovered automatically;
their precise cause was not diagnosed. No active session expired, and A/C
traffic remained lossless in the B-stop and wrong-pin samples. Immediate key
retirement, retry interruptions and the packet-budget/responder-first pause
remain availability considerations. No congestion control is implemented.

Specialist review still needs to cover the final protocol/cryptographic
composition and the suspend-aware expiry change. CRL publication/distribution
and the verifier's hard-age policy still bound revocation; immediate containment
requires explicit stop. Standalone expiry still requires restart. Physical
suspend, hypervisor pause and snapshot rollback remain unverified. Operator
disposition of the current residual risks is still required; lab approval is
not release-risk acceptance. The original reviewer reports remain unchanged.

## Diagnostic review follow-up, 2026-12-06

A closed-loopback-UDP-peer regression reproduced the historical message shape:
the prior code reported only "DTLS handshake failed". The confirmed issue is
lost error context: a fatal SSL_ERROR_SYSCALL may leave the OpenSSL queue empty,
while the socket cause is in errno. Handshake and confirmation paths now save
errno immediately after I/O and report it with the SSL error category, retaining
OpenSSL detail when present. See [OpenSSL 3.0 SSL_get_error](https://docs.openssl.org/3.0/man3/SSL_get_error/).
Authentication, key derivation, retry policy and protocol behavior are unchanged.

The new session_io regression requires the closed peer to report
SSL_ERROR_SYSCALL/ECONNREFUSED and a bound-but-silent peer to retain a bounded
timeout. All twelve release and ASan/UBSan groups passed. A local real-TUN
namespace regression with CRLs and ten-second renewal delivered 250/250 pings
with three authentications per client and no handshake failures in that run.
This fix was not redeployed on the VMs, and the four past VM errors still lack
enough information for a definitive diagnosis. A closed-peer reproduction is
not proof that those historical events were ECONNREFUSED.

PR #1 was checked read-only: its five CI jobs passed at remote 6228920, and
it remains a draft. That CI result does not cover later local changes. The
limited implementation follow-up here is not an independent specialist verdict.

The [final review prompt](FINAL_REVIEW_PROMPT.md) now supplies the reviewer
with exact scope and evidence requirements. The [operator decision record](RELEASE_ACCEPTANCE.md)
lists the current risks with all decisions explicitly pending. No operator
acceptance, release approval, new privileged VM test or PR publication occurred
as part of this follow-up. M9 remains open.
