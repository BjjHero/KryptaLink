# KryptaLink Development Log

This journal explains the project in plain language as it evolves. Each
milestone records what changed, why the design was chosen, how it was tested,
what remains incomplete, and which local Git checkpoint can restore it.

## How to describe the project

KryptaLink is a Linux VPN built in modern C++. It reads IP packets from a TUN
virtual network interface, wraps them in a versioned protocol, encrypts them,
and transports them to another peer over UDP. The receiving peer authenticates
and decrypts each packet before writing the original IP packet into its own TUN
interface.

The implementation is deliberately incremental. We first make resource
ownership and networking safe, then define packet framing, then prove cleartext
forwarding, and only then add authenticated encryption. This order makes faults
easier to isolate and avoids debugging routing, serialization, and cryptography
simultaneously.

## Git safety model

- `main` is the untouched original baseline at commit `5de864d`.
- Each completed milestone has a named local branch and checkpoint commit.
- Generated build output is ignored and can always be recreated.
- Nothing is pushed to GitHub until the project owner explicitly approves it.

To inspect the original baseline without deleting later work:

```bash
git switch main
```

To return to the latest completed work:

```bash
git switch milestone/m1-safe-primitives
```

## M0 - Project foundation

**Branch:** `milestone/m0-foundation`

**Checkpoint:** `339ea9d` (`chore: establish project foundation and roadmap`)

### Problem

The repository contained generated CMake files, object files, and a compiled
binary. Those files are machine-specific, obscure meaningful reviews, and can
become stale. The project also had no automated tests, strict compiler policy,
or continuous-integration definition.

### Changes

- Added `ROADMAP.md` with the ordered milestones and explicit completion rules.
- Added `.gitignore` and removed 36 generated build artifacts from tracking.
- Split the build into a reusable `kryptalink_core` library and the
  `kryptalink` command-line executable.
- Enabled strict compiler warnings with an optional warnings-as-errors mode.
- Integrated tests through CTest.
- Added a Linux CI workflow for GCC and Clang.
- Added the first UDP ownership and validation tests.
- Updated README build and test commands.

### Why this design

Separating the core library from `main.cpp` lets tests exercise production code
without launching the complete program. Keeping builds reproducible ensures a
clean checkout—not a previously generated binary—is what succeeds.

### Validation

After the Linux toolchain became available, the M0 checkpoint configured and
built successfully with CMake, Ninja, GCC 15, and warnings treated as errors.
Its CTest suite passed.

### Limitations at this checkpoint

- TUN descriptors were not yet automatically closed.
- Socket methods returned low-level error values with little context.
- The program was still a UDP echo demonstration, not a VPN tunnel.

## M1 - Safe system primitives

**Branch:** `milestone/m1-safe-primitives`

**Checkpoint:** `702579d` (`feat: harden system resource primitives`)

### Problem

Linux represents sockets and TUN interfaces as integer file descriptors. A
descriptor must be closed exactly once. Copying an owner can cause a double
close, while forgetting to close it leaks a kernel resource. The original
`TunDevice` leaked its descriptor, and networking failures did not preserve
enough operating-system context for diagnosis.

### Changes

- Added `UniqueFd`, a move-only RAII owner for POSIX file descriptors.
- Refactored both `TunDevice` and `UdpSocket` to use `UniqueFd`.
- Disabled copying and made ownership transfer explicit through move operations.
- Added TUN interface-name validation before privileged device operations.
- Changed TUN and UDP failures to typed exceptions that preserve `errno`.
- Added UDP receive-timeout configuration.
- Added local-endpoint inspection for reliable ephemeral-port tests.
- Made send and receive results `[[nodiscard]]` so ignored results are visible to
  the compiler.
- Gave the demo client a five-second receive timeout instead of allowing it to
  hang indefinitely.
- Expanded the test suite to cover descriptor closure, moves, replacement,
  release, validation, timeout reporting, and a real UDP loopback datagram.

### How RAII works here

RAII means the lifetime of a kernel resource follows the lifetime of a C++
object. `UniqueFd` closes its descriptor in its destructor. It cannot be copied,
but it can be moved; after a move, the old object is empty and the new object is
the sole owner. `TunDevice` and `UdpSocket` therefore gain safe cleanup without
duplicating close logic.

### Error-handling model

Programming or input errors, such as an invalid IPv4 address or negative
timeout, produce `std::invalid_argument`. Operating-system failures, such as a
failed bind or expired receive timeout, produce `std::system_error` containing
the original error code. The CLI catches these exceptions at its outer boundary
and prints a useful fatal-error message.

### Validation

- GCC 15 build with all configured warnings treated as errors: passed.
- Normal CTest run: passed.
- AddressSanitizer and UndefinedBehaviorSanitizer build and tests: passed.
- Synchronized localhost server/client test: passed.
- The server received and echoed the complete 22-byte demonstration payload.
- The client timeout path was also observed when no server was available.

### Limitations at this checkpoint

- Clang is configured in CI but is not installed in the current WSL environment.
- TUN creation itself is not exercised yet because that requires elevated Linux
  networking privileges.
- The UDP demo has no VPN frame format, session concept, encryption, or packet
  forwarding.

## Documentation standard for future milestones

Every completed milestone must update this journal with:

1. The problem being solved.
2. The implementation and important design decisions.
3. A plain-language explanation of new concepts.
4. Exact validation performed and its outcome.
5. Known limitations and deferred work.
6. The local branch and checkpoint commit.

Protocol formats and security decisions will additionally receive dedicated
documents under `docs/` when introduced.
