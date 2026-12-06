# Final protocol review handoff

Give the following prompt to the independent reviewer. Review the final source
checkpoint, not just the historical report or PR summary.

---

Review KryptaLink in D:/Gitty/KryptaFinalize/KryptaLink on
fix/security-review-followup (PR #1). Start by recording git rev-parse HEAD,
branch, tracked worktree changes and the reviewed base. Do not inspect, stage
or publish the unrelated untracked github/github.pub files. Work only inside
this repository; preserve M4 logs and all original reports. Do not push, merge,
change release status or claim operator risk acceptance.

State your review expertise and limitations. An AI review is not a credentialed
audit or security proof. Distinguish independent code inspection, tests you
actually execute, and historical evidence you only read.

Read docs/SECURITY_REVIEW.md, docs/PROTOCOL.md, docs/MULTI_CLIENT.md,
docs/TUNNEL.md, docs/RELEASE_CHECKS.md, docs/VM_HUB_ACCEPTANCE_LOG.md and
docs/RELEASE_ACCEPTANCE.md. Read the three original SECURITY_REVIEW*REPORT.md
files as historical reports; several original findings were corrected later.

Focus on these source paths and questions:

1. src/secure_session.cpp: mutual chain validation and pins, CRL verification
   and reload, DTLS 1.2/X25519/EMS/no-resumption checks, exporter binding, HKDF
   zero salt and domain separation, directional confirmation, loss/timeouts,
   errno/OpenSSL diagnostics and key cleanup. Assess the design; zero salt
   alone is not a defect (RFC 5869 section 2.2 explicitly permits it).
2. src/encrypted_data.cpp: KLD6 plus big-endian sequence nonce construction,
   one owner per directional key, consumed nonces on errors, 2^24 packet cap,
   authenticated headers, tag verification before replay-state advancement,
   zeroization and failure behavior. Give concrete counterexamples for claims.
3. src/peer_router.cpp and src/secure_hub.cpp: independent peer/session/route
   authorization, stale/future handshake results, key replacement, hard age
   from handshake launch, idle refresh, backoff, proactive renewal, responder
   listening, cancellation and replay/nonce state across reconnect.
4. include/session_clock.hpp and src/session_clock.cpp: CLOCK_BOOTTIME
   conversion, suspend-inclusive deadlines, fail-closed read errors, and
   expiry checks around polling/packet delivery. Distinguish Linux suspend
   from hypervisor freeze and snapshot rollback.
5. scripts/kryptalink-tun, packaging service units and the bounded VM runner:
   account/capability boundaries, secret ownership, rollback, cleanup and the
   security distinction between a console lab and a production installer.

Verify release and ASan/UBSan builds in WSL/Linux, not Git Bash without a
compiler. Current CMake directories may be reused only after inspecting their
cache/settings. Run meaningful local regressions, including session_io and
certificate_revocation. Keep the recorded 0999902 three-VM evidence attached
to that product checkpoint; later diagnostic changes were not deployed there.
Do not launch privileged VM tests without the owner's explicit approval for
that new test. Do not suspend the Windows host or alter host clocks.

Investigate the distinction between the four historical generic DTLS errors
and the new deterministic closed-UDP-peer reproduction. New diagnostics can
show SSL_ERROR_SYSCALL/errno; that does not establish what caused the old VM
events. Evaluate whether retry behavior and observed renewal loss require
further engineering or explicit availability-risk disposition.

Produce a report containing the exact reviewed commit, findings with severity,
file/line references, exploit/failure conditions, reproductions and recommended
remediation. List executed commands/results separately from historical claims.
Map each prior finding to resolved, incorrect, still open or unverified, with
evidence. Give a conditional release verdict and identify any required fixes.
Do not mark operator decisions as accepted: only the operator can fill those
fields in docs/RELEASE_ACCEPTANCE.md.
