# System constraints and performance gates

Version 1.2. Target: RTL9607C, 256 MiB, BSP-7. This is the numeric authority
for `API.md`, `architecture.md` and `../mgmt-limits.h`. Numeric changes require
explicit revision of all affected documents and tests. Measured results must
never be inferred from these planning targets.

## Mandatory limits

| Property | Value |
|---|---:|
| Combined adjusted management PSS | 20 MiB = 20,480 KiB maximum |
| Active password workers | 1 |
| Waiting password requests | 1 |
| Third outstanding password request | Reject with 429 auth_busy |
| Absolute session lifetime | 900 (default), 1800 or 3600 seconds, without sliding renewal |
| Configuration confirmation window | 90 seconds by default, 15–600 seconds or 0 for immediate commit |
| Concurrent configuration transactions | 1 |
| IPC message maximum | 16 KiB |
| IPC transport / identity | Connected SOCK_SEQPACKET / SO_PEERCRED |
| Mandatory per-message SCM_CREDENTIALS | No |

Count PSS of mgmtd, webd including TLS, authd, statsd, configd, access-guard, worker ordinary
overhead, management-specific recovery/measurement helpers and any future
management process. Optional termd is disabled. Count simultaneous supported
work, not just each service independently. Lifecycle activation does not waive
this ceiling and must never retire a service with required work, subscribers,
transactions or sessions.

The **only** allowed PSS exclusion is resident proportional memory belonging
to the worker's specifically identified temporary Argon2id working mapping.
Never subtract its virtual size, entire worker, stack, libraries, password or
IPC buffers. If the mapping cannot be identified reliably, claim no exclusion.
Report kernel/process overhead such as page tables separately when measured.

Argon2id initial parameters: memory 19,456 KiB (19 MiB), two passes, parallelism
one. Maximum temporary working allocation 32 MiB. These are proposed target
settings, not benchmark claims. Never silently weaken hashing to satisfy time
or memory targets. Physical memory still includes the working allocation; a
32 MiB working region gives an approximate 52 MiB planning envelope overall.

Soft process planning allocations: mgmtd 2 MiB, webd/TLS 6 MiB, authd 3 MiB,
statsd 2 MiB, configd 4 MiB, worker ordinary overhead 2 MiB, headroom 1 MiB.
Rebalancing is permitted only within the hard combined ceiling.

## Initial performance targets

| Workload | Target |
|---|---|
| Idle CPU, five-minute average | <=1% of one core |
| Two dashboards, shared 4 Hz telemetry, five minutes | <=5% of one core, excluding KDF |
| System summary / snapshot processing | p95 <=150 ms |
| SSE delivery after sample publication | p95 <=250 ms |
| Successful password verification | p95 <=5 seconds |
| Worker execution / waiting request deadlines | 12 seconds each |
| Network apply deadline | 30 seconds |
| Rollback restoration after trigger | Target <=30 seconds |
| Dashboard sampling | 4 samples/second |
| Simultaneous SSE clients / queued events per client | 4 / 2 |
| Idle-management forwarding throughput | >=95% of matching baseline |
| Initial compressed frontend payload | <=300 KiB |
| Useful initial wired-LAN UI display | <=2 seconds on reference client |

Measure HTTP processing excluding transit/rendering, and KDF queue and execution
times separately. Report p50/p95/p99/max with meaningful sample counts. Use
SCHED_BATCH or measured positive nice, not SCHED_IDLE by default. Kill and reap
timed-out workers; a signalled-but-unreaped worker still owns its active slot.
Cancel queued work promptly on disconnect, cancellation or queue timeout.
Rate-limit before admission; bound password representation before scheduling.

## Authentication and transport

Use salted Argon2id, verified kernel CSPRNG randomness, opaque >=256-bit session
tokens, Secure/HttpOnly/SameSite cookies, strict origin and CSRF validation,
HTTPS for credential-bearing endpoints, no permissive CORS and no arbitrary
command/raw-register API. Never persist/log plaintext passwords, raw session
tokens, CSRF tokens, private keys or verifier contents. Use dedicated service
identities and operation-specific authorization. configd independently verifies
administrator authorization through authd. Session expiry uses monotonic boot
time; reboot, authd restart and password change revoke sessions. Expired HTTP
requests return 401 and SSE closes. Cookie time cannot override server expiry.

Boot must test actual seqpacket/SO_PEERCRED behavior. Authenticate the peer
before application parsing. Reject truncated messages, unknown versions,
unknown operations/properties and unbounded requests. Connected service sockets
must not be passed to unrelated processes without an explicit trust review.

## Durable configuration and credentials

Before disruption: validate candidate, save last-known-good state and recovery
metadata, write the pending journal, sync files and parent directory, and verify
recovery is independent of configd. No durable acknowledgment means no apply.
mgmtd owns the apply watchdog and the configured confirmation deadline, which
starts only on successful application entering pending_confirmation.

Timeout, explicit rollback, apply failure/watchdog, configd crash, mgmtd restart
with pending state, and reboot with unconfirmed state all trigger recovery.
Never implicitly commit on reboot. Failed normal recovery enters a documented
safe recovery state. Test termination and power loss at multiple boundaries.

Credential, snapshot and journal writes use trusted directories, restrictive
permissions, no symlink traversal, complete short-write handling, file fsync,
exactly-once close, renameat, then directory fsync. Invalidate the tracked fd
**before** close; never blindly retry close after EINTR. Report directory-sync
failure after rename as durability-uncertain and reconcile it; do not claim
rollback or durable success. Safely remove abandoned temporary files.

Firewall/NAT/routes/WAN and rollback must account for existing rtk_fc flows.
Release requires verified invalidation/quiescence, a verified affected-offload
disable path, **or rejection of the unsupported mutation**. Never equate a
successful netfilter update with stale-flow policy enforcement. Do not
repeatedly flush tables during steady-state telemetry. No hardware crypto,
ioctl, sensor or upstream driver support may be assumed from advertising.

## Measurement and release

All final gates require the physical target and matching firmware/offload state.
Use smaps_rollup Pss, or sum smaps Pss, across all management processes at the
same sampling point. Record peak adjusted PSS and resident working-region PSS
at 100–250 ms intervals if overhead is acceptable, otherwise add allocation
instrumentation. Use proc/stat and process stat deltas; CPU is a percentage of
**one core**. Benchmark idle/dashboard for at least five minutes. No telemetry
history or periodic telemetry flash writes; no per-browser samplers, unbounded
queues, fabricated sensors, CDNs, gratuitous rerenders or polling without viewers.

Cover boot idle, first HTTPS activation, two dashboards, four streams, one
active plus one waiting login, config preparation/apply/pending/rollback,
crash recovery and long-running dashboard sessions. Fault tests cover killed
webd/authd/configd/mgmtd, hanging worker, three concurrent logins, disconnect
after address change, reboot with unconfirmed state, interrupted credential
writes/closes/renames/syncs, existing offloaded flows, invalidator failure, CPU
saturation, slow SSE consumers and wall-clock jumps.

Compare forwarding on the same firmware/configuration/offload state with
management stopped: LAN/LAN, LAN/WAN, NAT offload on/off, small/large packets
where possible. Record topology, generator, packet sizes, connections and link
rates. Deliberate policy changes may interrupt flows, not steady management.

Each report records build ID, BSP revision, kernel/compiler, board revision,
available RAM, process list, TLS settings, Argon2 settings, rtk_fc/offload state,
topology/generator, duration, peak adjusted and working PSS, CPU, HTTP/login
percentiles, rollback time, forwarding throughput, failures and pass/fail.
Raw data and scripts belong with private build artifacts, not public commits.

Hard gates cannot be waived by performance tuning. Proposed performance targets
may change only after target measurement and explicit specification revision.
When the three specifications disagree, stop and reconcile before implementation.


## Configuration confirmation policy

The authenticated `recovery/router` adapter stores `seconds` in the persistent
configuration tree. The default is 90 seconds. Integers from 15 through 600
set the timeout. An explicit zero commits successful applies immediately
using the same durable commit function as manual confirmation. A policy
change itself always requires confirmation within 90 seconds. Invalid files
fall back to 90 seconds. Apply failures, watchdog timeouts and interrupted
transactions still use the independent rollback path. With immediate commit,
a valid but unreachable configuration can require local console recovery.
