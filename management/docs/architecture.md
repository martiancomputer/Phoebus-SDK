# architecture.md — RTL9607C Management Backend Architecture

**Version:** 1.2
**Target:** Realtek RTL9607C, 256 MiB RAM, custom BSP-7 Linux firmware
**Status:** Implementation specification

## 1. Design goals

Build a secure, responsive, low-overhead router management backend for the custom RTL9607C firmware.

The frontend is a monochrome, terminal-inspired web UI. The backend must prioritize reliable networking, predictable memory use, safe configuration changes, and resistance to authentication abuse.

The system is **not OpenWrt**. Platform behavior must be derived from the actual BSP source and verified on the target hardware.

Primary invariants:

- Combined management backend PSS: **20 MiB maximum**, excluding only temporary KDF working memory.
- Authentication: **one active password hash, one waiting request**.
- Sessions: **15, 30 or 60 minute absolute expiry (default 15)**.
- Network configuration confirmation: **90 seconds by default**.
- Authentication IPC: Unix `SOCK_SEQPACKET` and `SO_PEERCRED`.
- Password verification: killable child process, not a non-cancellable thread.
- Hardware flow-cache handling: verified Realtek `rtk_fc` adapter.
- Recovery: independent of the continued survival of `configd`.

## 2. Process topology

```text
                         Browser
                            |
                        HTTPS/TLS
                            |
                 +---------------------+
                 | mgmtd               |
                 | resident supervisor |
                 | socket activation   |
                 | rollback guardian   |
                 +---------------------+
                            |
                  activated listener FD
                            |
                 +---------------------+
                 | webd                |
                 | HTTP API + UI       |
                 | session cookie      |
                 | CSRF/origin checks  |
                 +---------------------+
                    |       |       |
              Unix SOCK_SEQPACKET IPC
                    |       |       |
           +--------+       |       +---------+
           |                |                 |
     +-----------+    +-----------+    +-----------+
     | authd     |    | statsd    |    | configd   |
     | sessions  |    | telemetry |    | privileged|
     | rate limit|    | sampler   |    | mutations |
     +-----------+    +-----------+    +-----------+
           |                                   |
       fork/exec                         platform adapters
           |                                   |
     +-----------+                 +------------+-----------+
     | KDF worker|                 | netlink / firewall     |
     | Argon2id  |                 | vendor Wi-Fi/WAN       |
     | killable  |                 | Realtek rtk_fc         |
     +-----------+                 +------------------------+

   Optional, disabled in v1: termd
```

`mgmtd` is the only process required to remain resident when no administrator is connected.

Other services may remain resident **only if the combined 20 MiB PSS limit passes on-device testing**. Otherwise they are activated on demand and retired when safe.

The rollback guardian is a responsibility of `mgmtd`, not a mandatory extra resident daemon.

## 3. Process responsibilities

### 3.1 `mgmtd`: supervisor and rollback guardian

Responsibilities:

- Start during boot before normal network configuration activation.
- Recover any unconfirmed transaction from the previous boot.
- Bind the management listener when networking is ready.
- Activate `webd` when a connection arrives.
- Supervise child processes and restart eligible failed services.
- Track service dependencies and safe idle shutdown.
- Own the durable pending-transaction journal.
- Enforce the configured confirmation deadline.
- Launch an independent rollback helper if `configd` fails or hangs.
- Report process health through a protected internal interface.

`mgmtd` must not parse browser JSON, passwords, or arbitrary HTTP headers.

For socket activation, `mgmtd` owns the listening socket and passes the listening file descriptor to `webd`. `webd` performs `accept()` and TLS handling. The supervisor stops watching the listener for activation while `webd` is serving it, preventing competing accept loops.

The supervisor should have only the privileges necessary for process control, protected journal access, and recovery. If full root privileges are required by the BSP, its parser and IPC surface must remain minimal.

### 3.2 `webd`: HTTP API and static UI

Responsibilities:

- Serve versioned HTTP endpoints and frontend assets.
- Terminate TLS, unless an explicitly trusted local TLS terminator is used.
- Parse and validate bounded HTTP requests.
- Enforce cookie, origin, and CSRF handling.
- Ask `authd` to validate sessions.
- Request telemetry from `statsd`.
- Submit typed configuration operations to `configd`.
- Apply response security headers.
- Enforce HTTP client and streaming limits.

`webd` must run without privileges to reconfigure networking.

It must not execute arbitrary shell commands, write credential files, or directly modify firewall rules.

Use bounded request and response buffers. Avoid spawning one thread per connection.

A single-threaded `epoll` event loop is the preferred initial implementation.

### 3.3 `authd`: authentication and session authority

Responsibilities:

- Own the administrator credential verifier.
- Verify passwords using an isolated KDF worker.
- Enforce source-based and global login throttling.
- Enforce one active worker plus one waiting request.
- Create, validate, and revoke opaque sessions.
- Enforce the lifetime selected when the session was issued.
- Generate and validate session-bound CSRF tokens.
- Change the administrator password atomically.
- Revoke sessions after credential replacement.

`authd` runs as a dedicated unprivileged identity with access only to its credential directory and protected IPC socket.

It uses a **single-threaded `epoll` event loop**. Password hashing does not run in the event-loop process.

Session records are memory-resident. They are not persisted across reboot.

If `authd` exits or restarts, all sessions become invalid. This is intentional.

### 3.4 KDF worker

The KDF worker is a short-lived child created for password verification or password-verifier generation.

Preferred execution model:

1. `authd` admits a request to the active slot.
2. It creates private IPC file descriptors.
3. It `fork()`s and, preferably, `execve()`s a minimal worker executable.
4. The worker receives password material through private IPC, never argv or environment variables.
5. The worker performs Argon2id work and returns a bounded result.
6. The parent reaps the child and clears the active slot.

The child should:

- Drop unnecessary privileges.
- Close unrelated inherited descriptors.
- Set a parent-death signal where supported.
- Apply a bounded address-space or memory limit appropriate to the measured KDF configuration.
- Use a lower-priority scheduling policy.
- Zero sensitive temporary buffers where feasible.
- Exit immediately after one operation.

Default scheduling should use a positive nice value or `SCHED_BATCH`. `SCHED_IDLE` is an optional, benchmarked setting, not the default.

If the worker exceeds its deadline, `authd` kills and reaps it. The active slot is not reused until the old child is accounted for.

No third waiting slot exists.

### 3.5 `statsd`: shared telemetry sampler

Responsibilities:

- Sample CPU counters from `/proc/stat`.
- Sample memory from `/proc/meminfo`.
- Read network counters from verified kernel interfaces.
- Collect interface and link status.
- Compute rates from deltas and monotonic elapsed time.
- Publish one shared sample to all authorized consumers.

Initial sampling frequency: 4 Hz while telemetry is in use.

`statsd` must not start a separate polling loop for each browser.

Counters should be sampled using read-only kernel interfaces. Any Realtek-specific statistics path requires validation against the target BSP.

Telemetry history is bounded and held in RAM. No continuous flash logging.

### 3.6 `configd`: privileged configuration executor

Responsibilities:

- Validate typed configuration requests.
- Check base revision and transaction ownership.
- Independently verify administrator authorization through `authd`.
- Build a candidate configuration.
- Coordinate durable preparation with `mgmtd`.
- Apply networking changes through platform adapters.
- Coordinate hardware offload quiescence and invalidation.
- Report apply progress and terminal state.
- Restore known-good state on ordinary apply failures.

`configd` is privileged, but its accepted operation set is narrow and schema-driven.

It must never accept a raw command string from `webd`.

It must not be the sole owner of rollback state or rollback deadlines.

### 3.7 `termd`: optional future service

An unrestricted browser terminal is excluded from v1.

If implemented later, `termd` must be separately sandboxed, explicitly enabled, and reviewed for privilege escalation and memory impact. It is not part of the initial resource budget.

## 4. IPC architecture

Use connected Unix-domain `SOCK_SEQPACKET` sockets for service IPC.

Advantages:

- Message boundaries are preserved.
- No custom byte-stream framing state machine is needed.
- `SO_PEERCRED` identifies the connected peer.
- Socket permissions and service identities provide a local access boundary.
- Nonblocking operation integrates with `epoll`.

### 4.1 Peer authentication

At connection establishment:

1. Obtain `SO_PEERCRED`.
2. Verify expected UID and, where useful, GID/PID.
3. Map the peer identity to an explicit service role.
4. Reject unauthorized peers before parsing application requests.
5. Record the authenticated role for the lifetime of the connection.

Do not require `SCM_CREDENTIALS` on every message.

`SO_PEERCRED` describes the connection peer; it does not reauthenticate the sending process for every packet. Passing connected descriptors to unrelated processes is prohibited unless the trust model explicitly permits it.

Run a boot-time self-test using an actual `SOCK_SEQPACKET` socket pair and `SO_PEERCRED`. If the self-test fails, privileged IPC is disabled and the failure is reported.

### 4.2 IPC message format

Use one bounded JSON object per seqpacket initially:

```json
{
  "version": 1,
  "request_id": "req_1042",
  "op": "session.validate",
  "payload": {}
}
```

Rules:

- Maximum packet size: 16 KiB.
- Reject truncated packets using `MSG_TRUNC` detection.
- Validate operation names against a fixed allowlist.
- Validate payloads against operation-specific schemas.
- Apply per-operation deadlines.
- Reject unknown versions.
- Never deserialize arbitrary objects or execute embedded commands.
- Do not log passwords, session tokens, or credential verifier contents.

IPC responses include the matching `request_id`, success or failure status, and a bounded result.

### 4.3 Service authorization

Peer credentials authenticate **services**, not browser users.

For privileged configuration operations, `configd` must independently ask `authd` to validate the forwarded administrator session and the requested authorization context. `webd` asserting that a request is authorized is insufficient.

`configd` additionally validates the requested change against its own typed operation allowlist.

This prevents a parser bug in `webd` from becoming an arbitrary root command interface.

## 5. Authentication execution model

```text
Incoming login
      |
      v
Validate size and format
      |
      v
Source/global rate limit
      |
      v
Active slot available?
      |
   +--+--+
   |     |
  yes    no
   |     |
   |   Waiting slot available?
   |       |
   |    +--+--+
   |    |     |
   |   yes    no -> HTTP 429
   |    |
   |   queue with deadline
   |
   v
fork/exec KDF worker
   |
   +-- result ------> create session / reject
   |
   +-- timeout -----> kill, reap, reject
   |
   v
Release active slot
   |
   v
Admit next valid waiting request
```

Disconnects and expired queued requests must be removed promptly.

The rate limiter must prevent a single source from monopolizing the active and waiting slots.

### Password storage

Store the Argon2id verifier in a dedicated directory accessible only to `authd` and trusted recovery mechanisms.

Recommended initial layout:

```text
/var/lib/router-mgmt/auth/
    credentials
```

Directory mode: `0700`. Credential file mode: `0600`.

The actual persistent path must be confirmed against the firmware's writable filesystem and overlay layout.

Never store plaintext passwords or reversible encrypted copies.

### Atomic credential replacement

The replacement sequence is:

1. Open the trusted parent directory.
2. Create a unique temporary file using directory-relative operations.
3. Use restrictive permissions and reject symlink traversal.
4. Write the complete verifier with short-write handling.
5. `fsync()` the temporary file.
6. Relinquish ownership of its file descriptor and close it.
7. `renameat()` the temporary file over the destination.
8. `fsync()` the parent directory.
9. Report success only after the durability sequence completes.
10. Revoke all sessions.

Prevent double-close by setting the tracked descriptor to `-1` **before** invoking `close()`:

```cpp
int closing_fd = std::exchange(fd, -1);
if (::close(closing_fd) != 0)
    throw SystemError("close");
```

The cleanup handler may close `fd` only if it is still nonnegative.

Do not blindly retry `close()` after `EINTR`; the descriptor may already have been released.

If rename succeeds but directory `fsync()` fails, the outcome is durability-uncertain. Report failure and reconcile the credential state rather than claiming an atomic rollback occurred.

## 6. Session lifecycle

A session is created only after successful password verification.

Internal session record:

```text
token_hash
csrf_token_hash
created_boottime
expires_boottime = created_boottime + issued_lifetime_seconds
created_walltime (display only)
```

On every authenticated request, `authd` compares the current monotonic time against `expires_boottime`.

Session activity never modifies the deadline.

A session is removed on logout, password change, expiry, service restart, or reboot.

SSE streams are terminated at expiry even if no new HTTP request arrives.

## 7. Configuration transaction architecture

### 7.1 Durable state

`mgmtd` owns a persistent transaction journal containing:

- Transaction identifier.
- Base configuration revision.
- Candidate configuration revision or digest.
- Last-known-good configuration snapshot reference.
- Transaction state.
- Boot identity.
- Enough recovery metadata to restore all affected subsystems.

Do not persist administrator session tokens or plaintext credentials in the journal.

The journal must be durably written and its parent directory synced **before** the first potentially disruptive configuration mutation.

### 7.2 Apply sequence

```text
configd validates request
         |
         v
configd verifies auth with authd
         |
         v
Prepare typed candidate
         |
         v
Snapshot last-known-good state
         |
         v
mgmtd durably records pending transaction
         |
         v
Quiesce relevant offload, if required
         |
         v
Apply kernel and service configuration
         |
         v
Invalidate affected rtk_fc flows
         |
         v
Resume verified offload path
         |
         v
Report applied state to mgmtd
         |
         v
mgmtd starts configured confirmation timer
         |
     +---+---+
     |       |
  Confirm  Timeout/failure
     |       |
  Commit   Roll back
```

The apply phase has a separate finite deadline. A hung apply cannot postpone recovery indefinitely.

### 7.3 Confirmation

Only an authenticated request may confirm a transaction.

`mgmtd` serializes confirmation against timeout processing. A confirmation received after the authoritative deadline is rejected even if the browser's countdown has not yet reached zero.

After confirmation:

1. Persist the committed revision.
2. Mark the journal terminal.
3. Sync the relevant directory.
4. Release the global transaction lock.
5. Remove obsolete recovery data when safe.

### 7.4 Rollback

Rollback must work when:

- The browser disconnects.
- The LAN IP changes.
- `webd` exits.
- `configd` crashes.
- The apply phase hangs.
- The configured confirmation deadline expires.
- The router reboots before confirmation.

`mgmtd` must be able to launch a minimal recovery helper without relying on a healthy `configd` process.

Rollback restores the last-known-good persistent configuration **and** reconciles runtime network state, including hardware flow-cache invalidation where required.

If rollback cannot restore the expected state, enter a documented recovery mode rather than silently marking the transaction successful.

### 7.5 Reboot recovery

At boot:

1. Read and validate the transaction journal.
2. Detect an unconfirmed or interrupted transaction.
3. Restore last-known-good state before normal network activation.
4. Reconcile firewall, routes, interfaces, and offload state.
5. Mark recovery complete only after verification.
6. Start the normal management listener.

Do not attempt to continue a pre-reboot configured timer. Any transaction unconfirmed at reboot is rolled back.

## 8. Realtek platform adapter layer

All SoC- and BSP-specific behavior lives behind explicit adapters.

Suggested interfaces:

```cpp
class NetworkInterfaceAdapter;
class FirewallAdapter;
class NatAdapter;
class WanAdapter;
class WifiAdapter;
class RtkFlowCacheAdapter;
class PlatformTelemetryAdapter;
```

The exact adapter set depends on the capabilities verified in the BSP.

Adapters must report:

- Whether the feature exists.
- Whether the required operation is supported.
- Whether the operation succeeded.
- Whether the resulting state can be verified.
- Whether rollback is supported.

### `rtk_fc` adapter

The hardware-NAT flow-cache module is `rtk_fc`.

A proposed application interface is:

```cpp
class RtkFlowCacheAdapter {
public:
    bool available() const;
    Result quiesceOffload();
    Result flushAffectedFlows(const NetworkChange&);
    Result resumeOffload();
};
```

These are application-level method names, **not claimed vendor kernel symbols**.

Before implementation, inspect the BSP source and live system to identify the actual safe control mechanism.

Test whether:

- The cache can be disabled or quiesced.
- Individual flows can be invalidated.
- A full flush is supported.
- Flushing is synchronous or asynchronous.
- A completion condition can be observed.
- The offload state can be restored.
- Existing flows respect newly applied firewall and NAT policy.

If a safe interface cannot be verified, reject affected configuration changes or use a separately verified offload-disable fallback.

The same protection applies during rollback.

### Hardware crypto

Do not design the authentication path around unverified SoC crypto acceleration.

The observed kernel crypto registrations are software implementations. Other vendor crypto engines may exist, but their availability and API integration require separate verification.

Argon2id must be benchmarked as a software KDF on the target CPU.

## 9. Service activation and lifecycle

When all services fit within the combined PSS budget, keeping them resident is permitted.

Otherwise:

- `mgmtd` remains resident.
- `webd` activates on incoming management traffic.
- `authd` activates on authentication or session-validation demand.
- `statsd` activates when telemetry is requested.
- `configd` activates for configuration operations.
- Idle services shut down only after their work and dependencies are complete.

Lifecycle restrictions:

- Do not stop `authd` while valid sessions must remain usable.
- Do not stop `statsd` while telemetry subscribers exist.
- Do not stop `webd` while serving requests or active streams.
- Do not stop `configd` during an apply or rollback.
- Do not stop the rollback guardian while a transaction is pending.
- A process crash must not erase the durable transaction journal.

Avoid a timer that indiscriminately kills services after a fixed idle interval without checking outstanding work.

## 10. Resource management

The complete management process set must meet the 20 MiB PSS limit defined in `constraint.md`.

This includes:

- `mgmtd`.
- `webd`.
- `authd`.
- `statsd`.
- `configd`.
- Optional activated services.
- KDF worker executable, stack, shared libraries, and ordinary overhead.
- TLS libraries and management-specific helper processes.

Only the worker's temporary Argon2id working allocation may be excluded from the 20 MiB PSS calculation.

Temporary KDF memory is still real RAM usage and has its own cap.

Use:

- Bounded HTTP bodies.
- Bounded IPC packets.
- Bounded telemetry buffers.
- Shared telemetry sampling.
- No per-client worker threads.
- No unbounded in-memory logs.
- No persistent telemetry writes.
- Service activation when necessary.

## 11. Security boundaries

| Component | Privilege | Trust boundary |
|---|---|---|
| Browser | Untrusted | HTTP, cookie, CSRF |
| `webd` | Unprivileged | Parses untrusted HTTP |
| `authd` | Dedicated identity | Credentials and sessions |
| KDF worker | Restricted child | Password processing only |
| `statsd` | Unprivileged | Read-only telemetry |
| `configd` | Privileged | Typed network mutations |
| `mgmtd` | Minimal required privilege | Supervision and rollback |

Hardening priorities:

- Dedicated service identities and socket permissions.
- `SO_PEERCRED` authorization on every IPC connection.
- No shell interpolation of API data.
- Directory-relative safe file operations.
- Close-on-exec descriptors by default.
- Drop capabilities after initialization.
- Apply seccomp or other sandboxing where supported by the BSP.
- Redact secrets and tokens from logs.
- No public debug or raw hardware-control endpoints.
- Fail closed when safe network-policy enforcement cannot be proven.

## 12. Boot order

```text
Mount required filesystems
        |
        v
Start mgmtd
        |
        v
Verify IPC peer-credential support
        |
        v
Inspect pending transaction journal
        |
        +-- pending --> recover last-known-good state
        |
        v
Initialize verified platform adapters
        |
        v
Activate normal network configuration
        |
        v
Bind management listener
        |
        v
Socket-activate webd on demand
```

The exact integration with the BSP init system must be established from the firmware tree. Do not assume systemd or OpenWrt procd.

## 13. Observability

Provide bounded, structured logs with:

- Timestamp.
- Service name.
- Request or transaction ID.
- Operation name.
- Result code.
- Duration.
- Safe error classification.

Never log passwords, raw session tokens, CSRF tokens, private keys, or full credential records.

Record significant events:

- Authentication failures and throttling.
- KDF worker timeout.
- Session revocation.
- Configuration preparation, apply, confirmation, and rollback.
- Recovery after reboot.
- Hardware offload invalidation failures.
- Service crashes and restarts.

A ring buffer or rate-limited log destination is preferred to uncontrolled flash writes.

## 14. Implementation order

1. Establish target toolchain, kernel feature availability, and init integration.
2. Implement `mgmtd` and the authenticated IPC transport.
3. Implement `authd` with killable KDF worker and atomic credential storage.
4. Implement `webd` session handling and basic system endpoints.
5. Implement `statsd` and bounded SSE telemetry.
6. Implement read-only Realtek platform adapters.
7. Verify `rtk_fc` controls against BSP source and target behavior.
8. Implement durable transaction journal and independent rollback helper.
9. Implement typed configuration mutations.
10. Run fault injection, reboot recovery, security tests, and performance gates.

Do not ship configuration mutation endpoints before the rollback guardian and flow-cache safety checks are working.

## 15. Definition of done

The architecture is complete when it survives realistic target-device tests involving concurrent logins, expired sessions, slow telemetry consumers, configuration-induced disconnection, killed daemons, interrupted writes, reboot during apply, and existing hardware-offloaded flows.

Passing unit tests on a desktop is insufficient. All release gates in `constraint.md` must be verified on the RTL9607C.


## Configuration confirmation policy

The authenticated `recovery/router` adapter stores `seconds` in the persistent
configuration tree. The default is 90 seconds. Integers from 15 through 600
set the timeout. An explicit zero commits successful applies immediately
using the same durable commit function as manual confirmation. A policy
change itself always requires confirmation within 90 seconds. Invalid files
fall back to 90 seconds. Apply failures, watchdog timeouts and interrupted
transactions still use the independent rollback path. With immediate commit,
a valid but unreachable configuration can require local console recovery.
