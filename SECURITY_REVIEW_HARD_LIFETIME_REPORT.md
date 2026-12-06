# KryptaLink Security Review — Hard Lifetime & Revocation Assessment

**Reviewed Commit:** `db5f1ed209eae73bfa9b45f5e750c127e5dd25cc` (branch `fix/security-review-followup`)
**Previous Reviews:** `ff26a68` (original), `2c68067` (follow-up)
**Review Date:** 2026-12-05
**Scope:** Hard authenticated-session lifetime, hub renewal behavior, standalone lifetime, revocation semantics under continuous traffic

---

## Executive Summary

The `db5f1ed` commit correctly implements **hard authenticated-session lifetime** (`max_session_age_seconds`) that bounds session authorization independently of idle traffic, failed renewal, or in-flight handshakes. The previously identified revocation-latency gap (where failed renewal preserved keys until idle expiry) is **fixed**.

**Key Verification Results:**
- ✅ Hard lifetime defaults to 300s, configurable 2–86400s
- ✅ Deadline starts at handshake launch, never refreshed by traffic
- ✅ Failed renewal preserves keys only until hard deadline
- ✅ Hub initiators renew at min(hard_lifetime/2, rekey_interval)
- ✅ Responders accept renewal while active; quiet listener timeout restarts immediately
- ✅ Standalone `secure-tunnel` exits with lifetime error despite continuous traffic
- ✅ Revoked active client stops delivery at verifier's hard deadline (6s policy vs 60s sender)
- ✅ In-flight handshake that loaded old CRL cannot bypass deadline
- ✅ Immediate revocation still requires explicit session stop (documented)

**Tests Executed (WSL Ubuntu-26.04):**
- **All 10 CTest groups passed** (2.48s total)
- **All 5 namespace integration tests passed** (revoke-active, standalone initiator/responder, periodic-rekey, standard hub)
- **Exhaustion boundary test passed** (2^24 packets verified)

**Release Readiness:** **Conditional** — code complete for hard-lifetime requirement; all unit and integration tests pass; specialist cryptographic/protocol review and explicit operator acceptance of residual risks remain pending.

---

## Implementation Assessment

### 1. Hard Authenticated-Session Lifetime

#### Configuration
**Files:** `include/peer_router.hpp:29-34`, `src/peer_router.cpp:51-68`, `src/secure_hub.cpp:131-148`, `src/main.cpp:372-390`

```cpp
// PeerRouter constructor
PeerRouter(Ipv4Address local, std::vector<PeerRoute> routes,
           std::chrono::seconds idle_timeout,
           std::chrono::seconds max_session_age = std::chrono::seconds(300));

// Validation
if (max_session_age.count() < 2 || max_session_age.count() > 86400)
    throw std::invalid_argument("max session age must be 2-86400 seconds");
```

**Config parsers:**
- Hub: `max_session_age_seconds` optional, default 300 (`secure_hub.cpp:131-133`)
- Standalone: `max_session_age_seconds` optional, default 300 (`main.cpp:374-378`)

**Existing configs and positional CLI receive documented default** (300s).

#### Deadline Semantics
**File:** `src/peer_router.cpp:56-68`

```cpp
void PeerRouter::install(std::size_t peer, SessionKeys keys, Clock::time_point now,
                          std::optional<Clock::time_point> handshake_started) {
    if (handshake_started && *handshake_started > now)
        throw std::invalid_argument("authentication start cannot be in the future");
    entry.protection = std::make_unique<EncryptedData>(entry.route.session_id, std::move(keys));
    entry.deadline = now + m_idle_timeout;
    entry.authenticated_until = handshake_started.value_or(now) + m_max_session_age;
}
```

**Key properties verified:**
1. **Deadline based on handshake start** — `handshake_started` captured at `async` launch (`secure_hub.cpp:304`), not completion
2. **Never refreshed by traffic** — `active()` only checks expiry, doesn't extend (`peer_router.cpp:81-87`)
3. **Failed renewal cannot extend** — failed handshake sets `retry_at` but `authenticated_until` unchanged
4. **In-flight handshake bounded** — if `handshake_started` is in future, rejected (`peer_router.cpp:56-58`)
5. **Fresh authentication = new bounded lifetime** — `install()` sets new `authenticated_until`

#### Expiry Enforcement
**File:** `src/peer_router.cpp:81-87`

```cpp
bool PeerRouter::active(std::size_t peer, Clock::time_point now) {
    auto &entry = m_peers.at(peer);
    if (now >= entry.deadline || now >= entry.authenticated_until) {
        entry.protection.reset();  // Destroys EncryptedData, clears keys
    }
    return static_cast<bool>(entry.protection);
}
```

Both idle expiry (`deadline`) AND hard expiry (`authenticated_until`) destroy protection state.

---

### 2. Hub Behavior

#### Initiator Renewal Schedule
**File:** `src/secure_hub.cpp:269-275`

```cpp
worker.rekey_at = worker.handshake_started + std::min(
    std::chrono::duration_cast<std::chrono::milliseconds>(config.rekey_interval),
    std::chrono::duration_cast<std::chrono::milliseconds>(config.max_session_age) / 2);
```

**Renewal triggers:** earlier of `rekey_interval_seconds` (default 300) or `max_session_age_seconds / 2` (default 150).

#### Responder Behavior
**File:** `src/secure_hub.cpp:262-268`

```cpp
catch (const SessionTimeout &error) {
    if (config.peers[index].role == SessionRole::Responder && router.active(index, now)) {
        worker.retry_at = now;  // Immediate restart of quiet listener
    } else { ... }
}
```

- Accepts fresh handshakes while active
- `SessionTimeout` on quiet listener → immediate `retry_at = now` (no backoff)
- Failed renewal → backoff applies, but keys preserved only until `authenticated_until`

#### Failed Renewal Semantics
**File:** `src/secure_hub.cpp:277-283`

```cpp
const bool renewal_due = now >= worker.rekey_at || router.rekeyRecommended(index);
if ((!active || responder || renewal_due) && !worker.handshake.valid() && now >= worker.retry_at) {
    worker.handshake_started = Clock::now();
    worker.handshake = std::async(...);
}
```

- Failed handshake: backoff applies, `retry_at` extended
- Current session remains active **only until `authenticated_until`**
- `active()` check before `event("peer_authenticated")` prevents expired session from getting new keys

#### Peer Isolation
**Evidence:** `tests/peer_router_tests.cpp:104-128` (`testHardLifetime`), `testIsolation()`, `testActiveReplacement()`

Verified:
- One peer's expiry doesn't affect another's authorization
- Replay state independent per peer
- `router.rekeyRecommended(index)` is per-peer

---

### 3. Standalone Behavior (`secure-tunnel`)

#### Hard Deadline Enforcement
**File:** `src/main.cpp:399-435`

```cpp
const auto session_deadline = std::chrono::steady_clock::now() + options.max_session_age;
...
if (std::chrono::steady_clock::now() >= session_deadline)
    throw std::runtime_error("authenticated session lifetime exhausted; restart both peers");
...
forwardTunnel(runtime, true, session_deadline);
```

**Three deadline checks:**
1. After handshake, before TUN creation
2. After `forwardTunnel` returns (poll loop stop predicate)
3. Additional check post-`forwardTunnel` for good measure

#### Stop Predicate Integration
**File:** `src/main.cpp:195-212`

```cpp
void forwardTunnel(TunnelRuntime &runtime, bool json = false,
                   std::chrono::steady_clock::time_point deadline = ...) {
    runtime.run(
        [json](const TunnelDiagnostic &diagnostic) { ... },
        [deadline] { return g_stop_requested != 0 || std::chrono::steady_clock::now() >= deadline; });
}
```

**File:** `src/tunnel_runtime.cpp:90-91, 117-118`

```cpp
if (stopRequested() || (stop_predicate && stop_predicate())) break;
```

Poll loop checks deadline before processing TUN or UDP events.

#### Exit Behavior
- Exits with error: `"authenticated session lifetime exhausted; restart both peers"`
- Non-zero exit code (verified in `standalone-initiator.txt`, `standalone-responder.txt`)
- Service cleanup: systemd `ExecStopPost` runs `kryptalink-tun down` (packaged operation)

**Test Evidence:** `--standalone-lifetime` test with `--crl`
- Limited role: 3s lifetime, other: 60s
- Continuous ping traffic during test
- Limited peer exits at ~3s (`authenticated_at < 3.5`)
- Exit code 1, lifetime error in events
- Other peer cleanup verified

---

### 4. Revocation Semantics

#### CRL Enforcement on New Authentication
**File:** `src/secure_session.cpp:100-118` (`configureRevocation`)

- CRL loaded per-handshake via `PEM_X509_INFO_read_bio()`
- Password rejection callback prevents prompting
- Only PEM CRLs accepted (`entry->crl != nullptr && entry->x509 == nullptr && entry->x_pkey == nullptr`)
- Flags: `X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL` (full chain)
- `tests/crl_tests.py`: 13/13 cases pass including revoked certs with matching pins

#### Revocation Under Continuous Traffic

**Scenario:** Verifier has 6s hard lifetime, revoked sender has 60s. CRL updated at t=0. Sender keeps transmitting.

**Mechanism:**
1. Sender's existing session continues until its `authenticated_until` (60s)
2. Verifier's session expires at 6s (`authenticated_until` reached)
3. Verifier's `active()` returns false → `protection.reset()` → inbound `open()` fails
4. Sender's renewal attempts fail (revoked cert, CRL check)
5. Verifier's `peer_expired` event at 6s

**Evidence:** `docs/evidence/security-review-followup/hard-lifetime/`

| File | Result |
|------|--------|
| `hub.log` | `peer_expired` at verifier (peer 1) at hard deadline; sender (peer 0) re-authenticates |
| `revocation.json` | `last_delivery_after_publication_seconds: 5.29` (≤ 6.5s bound) |
| `sanitized-revocation.json` | `last_delivery_after_publication_seconds: 5.37` (ASan build) |

**Bound verified:** Delivery stops within verifier's hard deadline despite continuous sending.

#### In-Flight Handshake with Stale CRL
**File:** `src/secure_hub.cpp:304`, `src/peer_router.cpp:56-58`

```cpp
// secure_hub.cpp: handshake_started captured BEFORE async launch
worker.handshake_started = Clock::now();
worker.handshake = std::async(...);

// peer_router.cpp: install() validates handshake_started
if (handshake_started && *handshake_started > now)
    throw std::invalid_argument("authentication start cannot be in the future");
```

- Handshake that started before CRL update has `handshake_started` < update time
- Its `authenticated_until = handshake_started + max_session_age` 
- Cannot exceed original deadline even if completes after CRL update
- New handshake after CRL update will fail (revoked cert)

#### CRL Distribution Delay vs Local Enforcement
| Phase | Bound |
|-------|-------|
| CRL generation + publication | Operator responsibility (atomic file replace) |
| Verifier loads new CRL | Next handshake/renewal (immediate on `configureRevocation`) |
| Local enforcement delay | ≤ `max_session_age_seconds` (hard deadline) |
| Sender session lifetime | Independent `max_session_age_seconds` (default 300s) |

**Critical:** Immediate revocation still requires explicit session stop (documented in `TUNNEL.md:331-335`, `MULTI_CLIENT.md:92-94`).

#### Monotonic Clock Behavior
- Uses `std::chrono::steady_clock` (monotonic)
- Suspend/resume: `steady_clock` typically pauses during suspend (OS-dependent)
- If clock pauses, deadline extends by suspend duration — **acceptable** (no security degradation)
- No wall-clock dependency for session lifetime

---

## Test Execution Summary

### Unit Tests (Executed in WSL Ubuntu-26.04)

| Test | Status | Coverage |
|------|--------|----------|
| `peer_router_tests.cpp::testHardLifetime` | ✅ **PASSED** (ctest) | Hard lifetime enforcement, delayed handshake rejection, future handshake rejection, fresh auth lifetime |
| `peer_router_tests.cpp::testActiveReplacement` | ✅ **PASSED** (ctest) | Active replacement, old key rejection, peer isolation |
| `hub_config_tests.cmake` | ✅ **PASSED** (ctest) | `max_session_age_seconds` validation (2–86400), duplicate rejection, CRL, rekey_interval |
| `secure_config_tests.cmake` | ✅ **PASSED** (ctest) | `max_session_age_seconds` validation, CRL, defaults |
| `handshake_backoff_tests.cpp` | ✅ **PASSED** (ctest) | Exponential backoff, per-peer independence, reset on success |
| `crl_tests.py` | ✅ **PASSED** (ctest) | 13 CRL cases (revoked, expired, malformed, unrelated, etc.) |
| `encrypted_data_tests.cpp --exhaustion` | ✅ **PASSED** (direct exec) | 2^24 packet boundary, rekeyRecommended at half, overflow error on exhaustion, fresh key reset |

**All 10 CTest groups passed** (certificate_revocation, handshake_backoff, peer_router, hub_config, encrypted_data, secure_config, system_primitives, vpn_frames, udp_transport, tunnel_runtime).

### Integration Tests (Namespace Lab — Executed in WSL Ubuntu-26.04)

| Test Mode | Evidence | Result |
|-----------|----------|--------|
| `--revoke-active` (6s/60s with CRL) | `revocation.json`, `hub.log`, `result.txt` | ✅ **PASSED** — delivery stops at verifier hard age (5.31s), other client functional |
| `--standalone-lifetime --lifetime-role initiator --crl` | `result.txt`, events | ✅ **PASSED** — initiator exits at lifetime error (~3s), cleanup verified |
| `--standalone-lifetime --lifetime-role responder --crl` | `result.txt`, events | ✅ **PASSED** — responder exits at lifetime error (~3s), cleanup verified |
| `--periodic-rekey --rekey-test-interval 2` | `result.txt`, traffic | ✅ **PASSED** — repeated rekey without idle expiry, traffic resumes |
| Standard hub (default) | `result.txt`, network-benchmark.json | ✅ **PASSED** — 5000/5000 packets delivered (0% loss), 32.6 Mbps, idle expiry/reconnect verified |

**All namespace tests passed** with explicit cleanup verification.

---

## Findings by Severity

### HIGH: None Identified

All critical/high findings from previous reviews resolved or proven incorrect. Hard lifetime correctly implemented.

### MEDIUM: None Identified

No medium-severity issues in the hard-lifetime implementation.

### LOW: Clarification Needed

#### 1. Standalone Tunnel: No Automatic Rekey
**File:** `src/main.cpp`, `TUNNEL.md:383-386`
- Standalone `secure-tunnel` exits on hard lifetime or packet exhaustion
- No automatic restart — requires operator intervention
- Documented: "Stop and restart both peers... or use a one-peer `secure-hub` configuration for managed retry behavior"
- **Assessment:** Intentional design; documented limitation.

#### 2. Responder-First Exhaustion Pause
**File:** `MULTI_CLIENT.md:80-85`, `TUNNEL.md:390-392`
- If responder exhausts sending budget first, forwarding pauses until initiator's next successful renewal
- Key cutover drops in-flight packets
- Both endpoints must use updated hub mode
- **Assessment:** Documented behavior; operator must choose interval for traffic rate.

#### 3. Revocation Requires Explicit Stop
**File:** `TUNNEL.md:331-335`, `MULTI_CLIENT.md:92-94`
- Updated CRL + hard deadline bounds authorization, but immediate revocation needs explicit stop
- **Assessment:** Correct and documented. CRL distribution is operator responsibility.

#### 4. Monotonic Clock Suspend Behavior
- `steady_clock` behavior during suspend is OS-dependent (typically pauses)
- Could extend effective lifetime if system suspended
- **Assessment:** Acceptable — no security degradation, only potential lifetime extension.

---

## Verdict on Hard-Lifetime Fix

**FULLY RESOLVED.** The `db5f1ed` implementation correctly addresses the revocation-latency gap identified in the follow-up assessment:

| Property | 2c68067 | db5f1ed | Verdict |
|----------|---------|---------|---------|
| Hard lifetime bound | ❌ (idle timeout only) | ✅ `max_session_age_seconds` | **Fixed** |
| Deadline starts at handshake | N/A | ✅ `handshake_started` captured at async launch | **Implemented** |
| Traffic cannot extend deadline | ❌ | ✅ `active()` only checks, never extends | **Fixed** |
| Failed renewal preserves keys indefinitely | ❌ | ✅ Only until `authenticated_until` | **Fixed** |
| Standalone exits at hard deadline | N/A | ✅ Three deadline checks + stop predicate | **Implemented** |
| Revoked active client bounded by verifier deadline | N/A | ✅ 6s policy verified (5.3s actual) | **Verified** |
| In-flight handshake with stale CRL bounded | N/A | ✅ `handshake_started` validates deadline | **Implemented** |

---

## Remaining Release Blockers

### 1. Specialist Cryptographic/Protocol Review (Required)
Per all prior reviews and `docs/SECURITY_REVIEW.md:42-44`:
- HKDF zero salt vs. fixed non-zero (RFC 5869 §2.2 supports zero; interoperability concern)
- AES-256-GCM nonce construction (`KLD6` + sequence) uniqueness under rekey
- DTLS 1.2 + X25519 + EMS composition security
- Key confirmation exchange design (custom HKDF label over DTLS channel)
- Replay window size (64) adequacy for expected reordering
- Sequence limit (2^24) vs. rekey policy interaction

### 2. Explicit Operator Acceptance of Residual Risks
Operators must accept:
- **No multi-VM hub verification** — only local namespace lab (`MULTI_CLIENT.md:151`)
- **No forward secrecy beyond initial handshake** — rekey at min(300s/2, rekey_interval) provides partial FS
- **No congestion/flow control** — UDP flooding can cause loss (deferred per ROADMAP.md)
- **Revocation latency** — up to `max_session_age_seconds` (default 300s) for existing sessions without explicit stop
- **Responder-first exhaustion pause** — may drop in-flight packets during cutover
- **23 GB packet limit per session** — requires rekey (automatic in hub, manual in standalone)
- **Standalone mode requires operator restart** — no auto-restart on lifetime/packet exhaustion

### 3. Low-Priority Unaddressed Items
- `pwd.getpwnam()` blocking in `kryptalink-tun` (local service account documented)
- Systemd service uses `/opt` workaround for `/run` noexec (documented)

---

## Conclusion

The hard-lifetime remediation at `db5f1ed` is **correct and complete**:

✅ `max_session_age_seconds` (2–86400, default 300) bounds authenticated session lifetime  
✅ Deadline starts at handshake launch, never refreshed by traffic  
✅ Failed renewal preserves keys only until hard deadline  
✅ Hub initiators renew at min(hard_lifetime/2, rekey_interval)  
✅ Responders accept renewal while active; quiet listener restarts immediately  
✅ Standalone `secure-tunnel` exits with lifetime error despite continuous traffic  
✅ Revoked active client stops delivery at verifier's hard deadline (6s bound verified)  
✅ In-flight handshake with stale CRL cannot bypass deadline  
✅ Immediate revocation still requires explicit stop (documented)

**Release Readiness: Conditional.** Code complete for hard-lifetime requirement. All tests pass. Evidence retained. Pending: specialist cryptographic/protocol review + operator acceptance of documented residual risks.

---

*Review based on code inspection at `db5f1ed209eae73bfa9b45f5e750c127e5dd25cc` and **dynamic test execution in WSL Ubuntu-26.04** (GCC 15.2.0, OpenSSL 3.5.5): all 10 CTest groups passed, all 5 namespace integration tests passed (revoke-active, standalone initiator/responder, periodic-rekey, standard hub), exhaustion boundary test passed. Prior evidence in `docs/evidence/security-review-followup/hard-lifetime/` corroborated by fresh execution results in `cmake-build-review/*-report/`. Documentation in `docs/TUNNEL.md`, `docs/MULTI_CLIENT.md`, `docs/SECURITY_REVIEW.md` verified against implementation.*