# Release review and operator risk disposition

Status: DRAFT. No operator acceptance or specialist approval has been recorded.
Preparing this record does not accept any risk, close M9 or authorize a release.

## Release scope

- Candidate commit: pending final reviewed checkpoint.
- Intended deployment/use: pending operator statement.
- Reviewer and qualifications/limitations: pending.
- Independent review report and exact reviewed commit: pending.
- Required findings and remediation/verification: pending review.
- Operator name, decision and date: pending.

The bounded three-VM acceptance used product 0999902 and runner cacd25c.
Current PR CI at 6228920 passed five jobs: GCC/Clang secure and baseline,
plus sanitizers/fuzzing. These results do not approve subsequent source changes.
The local diagnostic follow-up passed all twelve release and ASan/UBSan CTest
groups, plus a CRL-enabled ten-second renewal namespace regression (250/250
replies). Its evidence is under evidence/security-review-followup/session-io.
It has not been redeployed on the VMs; CI for it remains pending publication.

## Risks requiring a decision

For each row the operator must choose fix before release, accept for the named
deployment with controls, or defer release. All current decisions are pending.

| ID | Residual risk / limit | Existing controls and evidence | Operator decision |
|---|---|---|---|
| R1 | Revocation depends on authentic CRL distribution and the verifier's hard session age; CRLs are optional and OCSP/download automation is absent. | Configure current signed chain-wide CRLs at both ends. Hard age defaults to 300 seconds from handshake launch. Stop affected sessions for immediate containment. | Pending |
| R2 | Key cutover, failed renewal or confirmation loss can interrupt delivery. VM renewal samples lost 0.4–0.8%; four generic DTLS failures recovered with no recorded session expiry. Their historical causes remain unknown. | Bounded retry/backoff, proactive renewal and hard-age enforcement. New socket diagnostics enable future investigation; they do not diagnose past errors. | Pending |
| R3 | Responder-first sending-budget exhaustion can pause that direction until the initiator successfully renews. Each directional key allows at most 2^24 records. | Half-budget proactive renewal for initiators; sender fails closed at exhaustion. Select an operational renewal interval for the traffic rate. | Pending |
| R4 | Standalone secure-tunnel requires operator restart after hard age or packet exhaustion. | Use updated secure-hub mode at both ends for unattended renewal, including one-peer clients. | Pending |
| R5 | No congestion control, retransmission or flow control; the replay window accepts only 64 sequence positions. Reordering/loss can affect applications. | Fixed IPv4 MTU of 1384; bounded input/record sizes and authenticated replay rejection. Size the deployment and use suitable application protocols. | Pending |
| R6 | Physical suspend/resume, hypervisor pause, snapshot rollback and migration have not been verified. | Linux CLOCK_BOOTTIME selection and controlled clock-advance TUN tests passed. Stop sessions before snapshot restoration/migration; do not reuse restored live session state. | Pending |
| R7 | Testing is bounded. Three-VM traffic/renewal/reconnect/pin rejection passed, but long soak and general fault campaigns remain open. Distribution OpenSSL internals were not sanitizer-instrumented. | Retain actual scope/results in RELEASE_CHECKS.md and VM_HUB_ACCEPTANCE_LOG.md; monitor service errors and forwarding. | Pending |
| R8 | Session keys are not ratcheted per packet. Exposure of a live directional key compromises records protected by that key; fresh ephemeral handshakes are the renewal boundary. | Fresh DTLS/X25519 handshake, distinct directional keys, explicit key erasure, timer and budget renewal, hard key age. Specialist review of this composition remains required. | Pending |

## Findings that cannot be closed by operator wording alone

Final review must assess DTLS 1.2, X25519 and Extended Master Session checks;
exporter/HKDF labels and zero salt; directional key confirmation and loss;
AES-GCM nonce uniqueness, headers and limits; replay handling; peer route
isolation; renewal ownership and lifetime; and privileged service cleanup.
Any confirmed required finding needs a fix and verification or a specific,
reviewed disposition. No new security proof is inferred from passing tests.

## Final decision record

Operator: pending

Reviewed candidate and report: pending

Per-risk decisions and required deployment controls: pending

Release decision and date: pending

After a decision, update docs/SECURITY_REVIEW.md and ROADMAP.md with the exact
reviewed commit, findings, evidence and operator disposition. Preserve original
reports. M9 remains open until its recorded requirements are satisfied.
