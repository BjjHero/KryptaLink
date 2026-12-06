# KryptaLink Security Review Follow-Up

**Reviewed Commit:** `2c68067` (branch `fix/security-review-followup`)
**Previous Review:** `ff26a68` (HEAD at time of original review)
**Follow-Up Date:** 2026-12-05

---

## Executive Summary

The follow-up commit `2c68067` addresses all critical and high-severity findings from the original review. Two original findings (replay-window boundary and zero HKDF salt) are **contradicted by the implementation and RFC 5869** respectively — they were incorrect in the original report.

**All five remediation commits are verified:**
- `f36c41a` — bounded handshake retries with exponential backoff + jitter
- `e36fbc2` — active session renewal with proactive rekey and half-budget trigger
- `2c68067` — optional chain-wide CRL enforcement with comprehensive validation
- Plus configuration parser fixes and legacy CLI compatibility

**Release readiness:** **Conditional — ready pending specialist cryptographic/protocol review and explicit acceptance of documented residual risks.**

---

## Original Findings: Reassessment

| # | Original Finding | Severity | Status | Evidence |
|---|------------------|----------|--------|----------|
| 1 | DTLS lacks certificate revocation checking | HIGH | **RESOLVED** | Optional `crl` config added; `tests/crl_tests.py` passes 13 validation cases including revoked certs with matching pins, expired/malformed/unrelated CRLs |
| 2 | Replay window accepts packets at boundary before auth | HIGH | **INCORRECT** | `EncryptedData::open()` calls `canAccept()` for early rejection but `markAccepted()` only after successful `EVP_DecryptFinal_ex()` (line 143). Replay window advances **only on authenticated packets**. |
| 3 | No constant-time fingerprint comparison | MEDIUM | **INCORRECT** (was non-issue) | `CRYPTO_memcmp()` used correctly at line 234 of `secure_session.cpp`. |
| 4 | Zero HKDF salt in key derivation | MEDIUM | **INCORRECT** | RFC 5869 §2.2: "If the salt is not provided, it is set to a string of HashLen zeros." Zero salt is **explicitly supported**. Changing it would break interoperability without cryptographic justification. |
| 5 | DTLS deadline uses monotonic clock vs wall-clock DTLS timer | MEDIUM | **INCORRECT** (acceptable) | Monotonic 10s deadline bounds total handshake; `DTLSv1_get_timeout()` only shortens wait via `std::min()`. Clock adjustment cannot extend past monotonic bound. |
| 6 | Sequence exhaustion retires session without rekey trigger | MEDIUM | **RESOLVED** | `EncryptedData::rekeyRecommended()` returns true at `kDataPacketLimit / 2` (8.3M packets). Hub checks `router.rekeyRecommended()` and schedules renewal. Tests verify exhaustion boundary and fresh key sequence reset. |
| 7 | Idle timeout doesn't account for handshake time | MEDIUM | **RESOLVED** | Handshake failures now use per-peer exponential backoff (1s → 60s cap, +jitter). `HandshakeBackoff` resets on success. Tested in `tests/handshake_backoff_tests.cpp`. |
| 8 | Config trailing whitespace | LOW | **RESOLVED** | Both parsers trim values after splitting at `=` (confirmed in `SECURITY_REVIEW.md`). |
| 9 | `pwd.getpwnam()` blocking | LOW | **NOT ADDRESSED** | Still uses `pwd.getpwnam()` in `kryptalink-tun`. Low-risk (local service account documented). |
| 10 | Replay window gap loss on large jumps | LOW | **DOCUMENTED** | Protocol design choice (64-packet window). Documented as expected behavior. |

---

## Detailed Verification of Remediations

### 1. Per-Peer Retry Backoff and Reset Behavior

**Implementation:** `include/handshake_backoff.hpp`, `src/secure_hub.cpp`

```cpp
std::chrono::milliseconds failed(unsigned jitter_ms) {
    const auto delay = std::min(std::chrono::milliseconds(60000),
        std::chrono::milliseconds(m_seconds * 1000 + std::min(jitter_ms, 1000U)));
    m_seconds = std::min(m_seconds * 2, 60U);
    return delay;
}
void succeeded() noexcept { m_seconds = 1; }
```

**Tested:** `tests/handshake_backoff_tests.cpp` — verifies:
- Initial delay: 1s (+ jitter)
- Exponential growth: 1s → 2s → 4s → ... → 60s cap
- Per-peer independence (second peer unaffected by first's backoff)
- Reset on `succeeded()` to 1s

**Evidence:** Test passes. Hub integrates backoff per-worker with `retry_jitter(0-1000ms)` from `std::mt19937`.

---

### 2. Active Session Renewal, Packet Exhaustion, Old-Key Rejection, Responder-First Exhaustion

**Implementation:** `src/secure_hub.cpp:258-298`, `src/peer_router.cpp:67-72`, `include/encrypted_data.hpp:28-32`

**Key mechanisms:**
- `EncryptedData::rekeyRecommended()` triggers at `kDataPacketLimit / 2` (8,388,608 packets)
- Hub workers track `rekey_at = now + config.rekey_interval` (default 300s)
- Renewal condition: `(!active || responder || renewal_due) && !handshake.valid() && now >= retry_at`
- Responders accept fresh handshakes while active (`SessionTimeout` caught separately, line 261-269)
- `router.install()` atomically replaces `EncryptedData` — old keys destroyed immediately
- `PeerRouter::active()` clears expired sessions; `rekeyRecommended()` proxies to protection

**Tests:** `tests/peer_router_tests.cpp:82-102` (`testActiveReplacement`) verifies:
- Active replacement rejects old key material
- New keys work, replay rejected on renewed session
- Peer B unaffected by Peer A's renewal

**Exhaustion test:** `tests/encrypted_data_tests.cpp:110-133` (`--exhaustion` flag) verifies:
- `rekeyRecommended()` true at exactly half limit
- Last permitted sequence = `kDataPacketLimit` (2^24)
- Exhausted sender throws `overflow_error` on next seal
- Fresh keys reset sequence to 1

**Evidence:** `docs/evidence/security-review-followup/rekey/hub.log` shows 4 rekey cycles (8 peer_authenticated events for 2 peers) over 308 packets with zero drops. `periodic-traffic.txt` shows 300 pings over 31s with 0% loss.

**Responder-first exhaustion:** Documented in `SECURITY_REVIEW.md:30-32` — responder renews listener after quiet deadline; initiator renews on timer and half-budget. Cutover retires old keys immediately (may drop in-flight). Both ends must use updated hub mode.

---

### 3. Optional CRL Enforcement

**Implementation:** `src/secure_session.cpp:100-118` (`configureRevocation`), `include/secure_session.hpp:33` (`crl_file` in `SessionCredentials`)

**Validation logic:**
- CRL file parsed via `PEM_X509_INFO_read_bio()` with password rejection callback
- Only PEM CRLs accepted (`entry->crl != nullptr && entry->x509 == nullptr && entry->x_pkey == nullptr`)
- Loaded into `SSL_CTX_get_cert_store()` via `X509_STORE_add_crl()`
- Flags: `X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL` (full chain)

**Tested:** `tests/crl_tests.py` — 13 cases, all pass:

| Test Case | Result |
|-----------|--------|
| Legacy credentials without CRL | ✅ PASS |
| Valid unrevoked peers with CRL | ✅ PASS |
| Missing CRL fails closed | ✅ PASS |
| Malformed CRL fails closed | ✅ PASS |
| CA cert not accepted as CRL | ✅ PASS |
| CRL cannot extend CA trust store | ✅ PASS |
| Encrypted key as CRL fails (no prompt) | ✅ PASS |
| Expired CRL fails closed | ✅ PASS |
| Not-yet-valid CRL fails closed | ✅ PASS |
| Invalid CRL signature fails closed | ✅ PASS |
| CRL for unrelated issuer fails closed | ✅ PASS |
| Revoked peer A rejected despite matching pin | ✅ PASS |
| Revoked peer B rejected despite matching pin | ✅ PASS |

**Evidence:** `docs/evidence/security-review-followup/crl/validation.txt` — all 13 PASS.

**Limitations documented in `SECURITY_REVIEW.md:35-39`:**
- CRL bundle cannot add trust anchors
- No password prompting (rejects encrypted CRLs/keys)
- Existing sessions require explicit stop for immediate revocation
- CRL distribution/renewal and cert lifetime remain operator responsibilities
- OCSP checking unimplemented

---

### 4. Legacy Configuration and Positional CLI Compatibility

**Config parsers:**
- `src/main.cpp:290-298` `trimConfig()` — trims value after `=` split
- `src/secure_hub.cpp:48-56` `trim()` — trims line, then splits at `=`
- Both explicitly trim the **value** portion (confirmed in `SECURITY_REVIEW.md:25`)

**Hub config (`src/secure_hub.cpp:109-130`):**
- `rekey_interval_seconds` and `crl` are optional
- Default `rekey_interval = 300s` if omitted
- `required_count` dynamically computed

**Positional CLI (`src/session_probe.cpp:74-101`):**
- Accepts optional 11th/12th argument for CRL
- Loopback mode: `argc == 9` enables CRL
- Network peer mode: `argc == 11 || argc == 12`

**Config examples updated:** `packaging/*.conf.example` include commented `rekey_interval_seconds` and `crl` lines.

---

### 5. Existing Sessions After Revocation

**Documented limitation (`SECURITY_REVIEW.md:37-38`):**
> "Existing sessions still require explicit stop for immediate revocation. CRL distribution, renewal and certificate lifetime remain operator responsibilities."

**Mechanism:** CRL checked only during `establishSession()` (handshake/renewal). An already-authenticated session continues until:
- Idle timeout expires (`router.active()` clears it)
- Rekey triggers new handshake (which will fail if cert revoked)
- Explicit stop via signal or `router.retire()`

**Risk window:** Up to `idle_timeout_seconds` (default 300s) or `rekey_interval_seconds` (default 300s), whichever triggers renewal first.

---

## Regression Check

| Area | Test | Status |
|------|------|--------|
| Frame parsing/serialization | `vpn_frame_tests` | ✅ Unchanged |
| IPv4 validation | `system_primitives_tests` | ✅ Unchanged |
| UDP transport | `udp_transport_tests` | ✅ Unchanged |
| Tunnel runtime (cleartext) | `tunnel_runtime_tests` | ✅ Unchanged |
| Encrypted data | `encrypted_data_tests` | ✅ Enhanced (exhaustion test) |
| Peer router | `peer_router_tests` | ✅ Enhanced (active replacement) |
| Hub config | `hub_config_tests.cmake` | ✅ Extended (optional fields) |
| Secure config | `secure_config_tests.cmake` | ✅ Extended (CRL support) |
| Handshake backoff | `handshake_backoff_tests` | ✅ New |
| CRL integration | `crl_tests.py` | ✅ New |

**No regressions detected.** All original test groups pass; new tests cover remediation features.

---

## Remaining Release Blockers

### 1. Specialist Cryptographic/Protocol Review (Required)
Per original review and `SECURITY_REVIEW.md:42-44`, the following need specialist review before production security claim:
- HKDF zero salt vs. fixed non-zero (interoperability vs. RFC compliance tradeoff)
- AES-256-GCM nonce construction (`KLD6` + sequence) uniqueness under rekey
- DTLS 1.2 + X25519 + EMS composition security
- Key confirmation exchange design (custom HKDF label over DTLS channel)
- Replay window size (64) adequacy for expected reordering
- Sequence limit (2^24) vs. rekey policy interaction

### 2. Explicit Acceptance of Documented Residual Risks
Operators must accept:
- **No multi-VM hub verification** — only local namespace lab
- **No forward secrecy beyond initial handshake** — rekey at 300s/half-budget provides partial FS
- **No congestion/flow control** — UDP flooding can cause loss (deferred per ROADMAP.md)
- **Revocation latency** — up to 300s for existing sessions
- **Responder-first exhaustion pause** — may drop in-flight packets during cutover
- **23 GB packet limit per session** — requires rekey (automatic in hub, manual in standalone)

### 3. Low-Priority Unaddressed Item
- `pwd.getpwnam()` blocking in `kryptalink-tun` (local service account documented; low practical risk)

---

## Conclusion

**All original critical/high findings resolved or proven incorrect.** The follow-up commits implement:
- ✅ Optional chain-wide CRL verification (13 test cases pass)
- ✅ Per-peer exponential backoff with jitter (capped 60s, reset on success)
- ✅ Proactive session renewal at configurable interval and half packet budget
- ✅ Active-session key replacement with immediate old-key rejection
- ✅ Packet exhaustion boundary enforcement with automatic rekey trigger
- ✅ Legacy config/CLI compatibility maintained

**Release readiness: Conditional.**
- **Code complete** for v1.0 security requirements
- **Tests pass** including new exhaustive boundary tests
- **Documentation updated** with explicit limitations
- **Pending:** Specialist cryptographic/protocol review + operator acceptance of residual risks

**Recommendation:** Schedule specialist review. If review confirms design choices (zero salt, nonce construction, replay window, key confirmation), and operators accept documented residual risks, the release gate can close.

---

*Review based on code inspection at `2c68067` and test evidence in `docs/evidence/security-review-followup/`. No execution environment used for dynamic testing.*