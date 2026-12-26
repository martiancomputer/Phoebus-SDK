# API.md — Management API Specification

**Version:** 1.2
**Target:** Custom RTL9607C Linux firmware, BSP-7
**Status:** Implementation specification

## RAM trial SSID extension

The RAM trial additionally exposes the following authenticated operations;
these do not enable the general persistent configuration API below.

- `GET /api/v1/wifi/transaction`: current revision, configured SSIDs, transaction
  state, server-calculated remaining time and whether this session owns it.
- `POST /api/v1/wifi/ssid`: exact JSON keys `revision`, `idempotency_key`,
  `ssid2` and `ssid5`. The revision comes from the read endpoint; each SSID is
  1–32 UTF-8 bytes without controls. Unknown properties are rejected.
- `POST /api/v1/wifi/confirm` and `/api/v1/wifi/revert`: exact JSON key
  `transaction_id`, bound to the initiating authenticated session.

Mutations require the existing origin and CSRF checks. Apply returns `202`
while the supervisor's bounded child applies and checks only changed radios.
The configured confirmation window starts after verified apply. Replays of a
matching idempotency key return the same transaction; conflicting keys/data,
stale revisions and concurrent changes are rejected. Starting with insufficient
remaining session time is rejected rather than renewing the session.

Replies explicitly state `persistent: false`. Confirmation retains the change
only until reboot. Pending transactions recover from private RAM snapshots on
supervisor restart; reboot restores the immutable image defaults. This extension
does not claim production durable configuration or policy-safe offload changes.
Passwords, security modes, radio engineering settings, VLANs and forwarding
policy are not accepted by this operation. Production constraints remain in force
for the production persistent configuration API.

## RAM trial native configuration extension

The explicit RAM-only trial also exposes settings/read, settings/apply,
settings/transaction, settings/confirm and settings/revert under `/api/v1`.
Read, apply, confirm and revert use POST. Transaction status uses GET.
Read accepts `{component,target}`. Apply accepts
`{component,target,revision,idempotency_key,params}`. Confirm/revert accept
`{transaction_id}`. These authenticated operations use the existing CSRF and
origin checks. The supervisor owns the 30-second apply watchdog and configurable
confirmation window. One transaction is admitted across both controllers.
A fresh administrator session can confirm after changing the LAN address.

This trial's snapshots, journal, credentials and confirmed configuration live
in RAM. Reboot restores image defaults. Production persistence requirements in
the sections below remain release gates for a persistent implementation.

The Tailscale settings object includes `enabled`, `advertiseHome`,
`advertiseExit`, `acceptRoutes`, `exitNode` and `allowLanAccess`.
`advertiseExit` makes this router an exit node by advertising both default
routes. `exitNode` selects a different machine for the router's own uplink.
These settings are independent. Home subnet advertisement matches the actual
Home prefix, and exit advertisement alone does not advertise Home access.
Existing callers may omit `advertiseExit` to retain its current value.
Route and exit advertisements require approval under the tailnet's policy.
IPv6 exit forwarding requires IPv6 NAT support and a working IPv6 WAN.

Tailscale status uses GET `/api/v1/tailscale`. POST to its `/login`, `/logout`
and `/stop` suffixes uses an empty object. Interactive login returns an
allowlisted authorization URL after local daemon startup. Tailscale preferences
use the generic settings adapter. Cloud peer changes use the official account
administrator console.

The optional terminal uses POST `/api/v1/terminal/open`, `/read`, `/write`,
`/resize` and `/close`. Write accepts bounded base64 `data`, resize accepts
`rows` and `cols`. Other operations use an empty object. The terminal binds to
one authenticated session and its absolute expiry. Bounded diagnostic requests
use POST `/api/v1/diagnostic` with typed `tool` and `target` fields.

Adapter schemas and capability boundaries are summarized in the management
README. Unsupported combinations return validation errors. Physical-device
release gates remain unmeasured until the candidate is flashed and tested.

## 1. Scope

The management API serves the local router administration UI. It exposes authentication, system status, telemetry, network configuration, and safe configuration transactions.

It is not an OpenWrt API. It must not assume UCI, ubus, LuCI, systemd, nftables, or a particular Realtek SDK control interface.

All routes are prefixed with `/api/v1`.

The v1 implementation assumes one local administrator identity. Multi-user authorization, cloud management, and unrestricted browser terminals are outside the v1 scope.

## 2. API conventions

- Transport: HTTP/1.1 over HTTPS for credential-bearing operations.
- Encoding: UTF-8 JSON, except server-sent telemetry events.
- JSON request header: `Content-Type: application/json`.
- JSON response header: `Content-Type: application/json; charset=utf-8`.
- No cross-origin API access. Do not enable permissive CORS.
- Unknown JSON properties are rejected for security-sensitive mutations.
- Unknown routes return `404`.
- Unknown methods return `405` with `Allow`.
- Internal exceptions never expose file paths, hashes, credentials, shell output, or stack traces.

All JSON error responses use:

```json
{
  "error": {
    "code": "invalid_request",
    "message": "Request validation failed",
    "request_id": "01JEXAMPLE"
  }
}
```

The `message` is safe for display. The `code` is stable for client logic. `request_id` correlates the response with a redacted server log entry.

### Status codes

| Status | Meaning |
|---|---|
| `200` | Successful read or completed operation |
| `201` | Resource created |
| `202` | Asynchronous operation accepted |
| `204` | Successful operation without response body |
| `400` | Malformed request |
| `401` | No valid session or invalid credentials |
| `403` | Authenticated but not authorized, or CSRF check failed |
| `404` | Resource not found |
| `409` | State conflict, stale revision, or transaction already active |
| `413` | Request body too large |
| `422` | Semantically invalid configuration |
| `429` | Authentication busy or rate-limited |
| `500` | Unexpected internal error |
| `503` | Required backend or safe hardware adapter unavailable |
| `504` | Bounded backend operation timed out |

### Size limits

| Input | Limit |
|---|---:|
| General HTTP JSON request body | 64 KiB |
| Authentication request body | 4 KiB |
| Password UTF-8 representation | 256 bytes |
| Internal IPC message | 16 KiB |
| Concurrent telemetry streams | 4, initial limit |
| Concurrent sessions | 8, initial limit |

The configurable limits above are proposed v1 defaults, not measurements of the RTL9607C.

## 3. Authentication and sessions

### Security invariants

1. Sessions expire **900, 1800 or 3600 seconds after successful authentication** (default 900), regardless of activity.
2. Activity never renews an existing session.
3. A reboot or `authd` restart invalidates all sessions.
4. Session tokens contain at least 256 bits of cryptographically secure randomness.
5. Session tokens are opaque and are never written to logs or persistent storage.
6. The server checks session expiry on every authenticated request.
7. Telemetry streams and other persistent connections terminate when the session expires.
8. Password verification permits **one active KDF worker and one queued request**. A third outstanding request is rejected.
9. Rate limiting occurs before KDF queue admission.

Use `CLOCK_BOOTTIME` or another verified monotonic clock for authoritative session deadlines. Wall-clock timestamps returned to the UI are informational.

### Session cookie

A successful login sets:

```http
Set-Cookie: mgmt_sid=<opaque-token>; HttpOnly; Secure; SameSite=Strict; Path=/api/v1; Max-Age=<issued-lifetime-seconds>
Cache-Control: no-store
```

The cookie is host-bound. If a LAN address change moves the UI to another host or IP, the administrator may need to authenticate again before confirming the change.

Do not weaken cookie security to make address changes more convenient.

### `POST /api/v1/auth/login`

Authenticate the local administrator.

Request:

```json
{
  "password": "administrator password"
}
```

Successful response: `200 OK`.

```json
{
  "session": {
    "issued_at": "2026-10-23T10:00:00Z",
    "expires_at": "2026-10-23T10:15:00Z",
    "expires_in_seconds": 900
  },
  "csrf_token": "<opaque-csrf-token>"
}
```

The `mgmt_sid` token is delivered through the HttpOnly cookie. During migration, the server also accepts an unambiguous legacy `sid` cookie. The scoped `mgmt_sid` cookie takes precedence when both names are present. Stale or malformed authentication cookies allow the public login page to load and produce `401 invalid_session` on protected endpoints.

Failure behavior:

- Invalid password: `401`, `invalid_credentials`.
- Rate limit exceeded: `429`, `rate_limited`.
- Active worker and waiting slot both occupied: `429`, `auth_busy`.
- Hash worker deadline exceeded: `503`, `authentication_unavailable`.

For `429`, include a bounded `Retry-After` header. Do not reveal whether the administrator account exists.

### `GET /api/v1/auth/session`

Returns the current session state and a CSRF token usable by the current browser session.

Successful response:

```json
{
  "authenticated": true,
  "session": {
    "expires_at": "2026-10-23T10:15:00Z",
    "expires_in_seconds": 412
  },
  "csrf_token": "<opaque-csrf-token>"
}
```

Expired or missing session: `401`.

The remaining lifetime is computed server-side. Reading this endpoint does not renew the session.

### `POST /api/v1/auth/logout`

Requires a valid session and CSRF token.

Returns `204 No Content`, clears the cookie, and invalidates the server-side session.

### `PUT /api/v1/auth/password`

Changes the local administrator password.

Request:

```json
{
  "current_password": "old password",
  "new_password": "new password"
}
```

Requirements:

- Verify the current password using the normal bounded KDF worker.
- Validate the new password without truncation.
- Store only a salted Argon2id password verifier.
- Replace the credential file atomically.
- Revoke every existing session after successful replacement.
- Never log either password.

Success: `204 No Content`, with the session cookie cleared.

Failure to durably replace the credential file must not be reported as success.

## 4. CSRF protection

Every authenticated state-changing HTTP request requires:

```http
X-CSRF-Token: <session-bound-token>
```

The server also validates `Origin` against the configured management origin. If `Origin` is absent, apply a documented strict fallback policy; do not blindly trust the request.

`SameSite=Strict` is defense in depth, not a substitute for CSRF validation.

CSRF tokens are bound to their session and become invalid when the session expires or is revoked.

## 5. System endpoints

### `GET /api/v1/system/summary`

Returns an inexpensive current snapshot.

Example:

```json
{
  "device": {
    "platform": "RTL9607C",
    "firmware_version": "custom-build",
    "uptime_seconds": 86400
  },
  "cpu": {
    "usage_percent": 8.2,
    "load_1m": 0.14
  },
  "memory": {
    "total_bytes": 268435456,
    "available_bytes": 145752064
  },
  "network": {
    "wan_link": "up",
    "lan_link": "up"
  }
}
```

These numbers are illustrative, not device measurements.

If a sensor or capability is unavailable, return `null` or omit the optional field according to the published schema. Do not fabricate values.

CPU usage is calculated over a sampling interval, not inferred from a single `/proc/stat` read.

### `GET /api/v1/system/capabilities`

Returns only verified runtime capabilities.

Example:

```json
{
  "telemetry": {
    "sse": true
  },
  "network": {
    "firewall_configuration": true,
    "hardware_flow_cache": {
      "module_detected": true,
      "safe_invalidation_supported": false
    }
  },
  "authentication": {
    "password_kdf": "argon2id"
  },
  "terminal": {
    "enabled": false
  }
}
```

The `hardware_flow_cache` example illustrates an important distinction: detecting `rtk_fc` does **not** prove that a safe flush or quiesce interface exists.

Hardware crypto acceleration must not be advertised unless independently verified. A software-only `/proc/crypto` registration is not evidence of acceleration.

### `GET /api/v1/network/interfaces`

Returns sanitized interface status collected through the verified platform adapter.

Example:

```json
{
  "interfaces": [
    {
      "id": "lan",
      "admin_up": true,
      "carrier": true,
      "rx_bytes": 12345678,
      "tx_bytes": 87654321
    }
  ]
}
```

The adapter defines how physical and logical interfaces map to stable public IDs. The API must not expose raw vendor pointers, kernel addresses, or unvalidated ioctl structures.

## 6. Telemetry

### `GET /api/v1/telemetry/snapshot`

Returns one telemetry sample:

```json
{
  "sample_time": "2026-10-23T10:01:00Z",
  "uptime_seconds": 86460,
  "cpu_usage_percent": 9.4,
  "rlx5281": {"enabled": false, "clock_khz": 0, "usage_percent": null},
  "memory_available_bytes": 144703488,
  "interfaces": [
    {
      "id": "wan",
      "rx_bytes": 91234567,
      "tx_bytes": 8234567,
      "rx_bytes_per_second": 12450,
      "tx_bytes_per_second": 4021
    }
  ]
}
```

Counter deltas must account for resets, wraparound, interface recreation, and changes in sampling interval.

### `GET /api/v1/telemetry/stream`

Authenticated Server-Sent Events (SSE), with `Content-Type: text/event-stream`.

Initial target sampling rate: **4 Hz**.

Example event:

```text
event: snapshot
data: {"uptime_seconds":86461,"cpu_usage_percent":8.7}
```

Rules:

- Maximum four simultaneous streams initially.
- One shared `statsd` sampler serves all subscribers.
- No independent per-browser `/proc` polling loops.
- Each client has a bounded output buffer.
- Slow consumers are disconnected rather than allowed to accumulate memory.
- Disconnect on logout, expiry, authorization failure, or service shutdown.
- Reconnect does not extend the session.
- No guaranteed historical replay in v1.

Telemetry must not persist samples to flash by default.

## 7. Configuration transactions

All connectivity-affecting configuration changes use a transaction with a **configured confirmation window**.

The browser must never directly invoke shell commands or write vendor configuration files.

### State machine

```text
prepared
   |
   v
applying
   |
   +---- failure ------> rolling_back ---> rolled_back
   |
   v
pending_confirmation
   |
   +---- confirm ------> committed
   |
   +---- timeout ------> rolling_back ---> rolled_back
   |
   +---- rollback -----> rolling_back ---> rolled_back
```

Only one configuration transaction may be active globally.

The backend owns the transaction state. The browser is not responsible for enforcing deadlines.

### `GET /api/v1/config`

Returns the current sanitized configuration and revision.

```json
{
  "revision": "r-1042",
  "network": {
    "lan": {
      "ipv4": {
        "address": "192.0.2.1",
        "prefix_length": 24
      }
    }
  }
}
```

Response includes:

```http
ETag: "r-1042"
Cache-Control: no-store
```

Never return password hashes, private keys, or stored plaintext secrets. Secret fields are write-only or represented as `configured: true`.

### `POST /api/v1/config/transactions`

Prepares and validates a typed configuration change.

Required headers:

```http
If-Match: "r-1042"
Idempotency-Key: <unique-client-generated-key>
X-CSRF-Token: <session-bound-token>
```

Example request:

```json
{
  "changes": {
    "network": {
      "lan": {
        "ipv4": {
          "address": "198.51.100.1",
          "prefix_length": 24
        }
      }
    }
  }
}
```

Response: `201 Created`.

```json
{
  "transaction_id": "tx_7c2e",
  "state": "prepared",
  "base_revision": "r-1042",
  "requires_confirmation": true,
  "summary": [
    "Change LAN IPv4 address to 198.51.100.1/24"
  ]
}
```

The server must validate the change against an explicit schema and reject unknown or unsupported fields.

A stale `If-Match` returns `409`, `revision_conflict`.

A second active transaction returns `409`, `transaction_in_progress`.

Idempotency keys are scoped to the authenticated administrator session and request payload. Reusing a key with different content is a conflict.

### `POST /api/v1/config/transactions/{id}/apply`

Begins the bounded apply operation.

Response: `202 Accepted`.

```json
{
  "transaction_id": "tx_7c2e",
  "state": "applying"
}
```

The client polls the transaction status. When application succeeds, the backend enters `pending_confirmation` and starts the configured timer.

An apply operation that stalls beyond its own deadline must fail and trigger rollback; the confirmation timer is not a substitute for an apply watchdog.

### `GET /api/v1/config/transactions/{id}`

Returns authoritative transaction status.

Example:

```json
{
  "transaction_id": "tx_7c2e",
  "state": "pending_confirmation",
  "confirm_remaining_seconds": 73,
  "requires_confirmation": true
}
```

`confirm_remaining_seconds` is derived from the rollback guardian's monotonic deadline, never from a browser timer.

The response must not expose secrets from the proposed configuration.

### `POST /api/v1/config/transactions/{id}/confirm`

Requires a valid authenticated session and CSRF token.

Accepts confirmation only while the transaction is in `pending_confirmation` and before the deadline.

Success: `200 OK`.

```json
{
  "transaction_id": "tx_7c2e",
  "state": "committed",
  "revision": "r-1043"
}
```

A repeated confirmation of an already committed transaction may return the same successful terminal state. Confirmation after rollback returns `409`.

If the LAN address changed, the administrator reconnects through the new address and authenticates again if necessary.

### `POST /api/v1/config/transactions/{id}/rollback`

Requests immediate rollback.

Response: `202 Accepted` while rollback is in progress. Poll the status endpoint for `rolled_back`.

Rollback is also automatic on timeout, apply failure, supervisor recovery, or reboot with an unconfirmed transaction.

## 8. Configuration validation

Validation must be implemented by typed backend adapters, not by constructing shell commands from JSON.

At minimum, validate:

- IPv4/IPv6 address and prefix syntax.
- Conflicting LAN/WAN subnets.
- Interface existence and role.
- DHCP pool consistency.
- Firewall rule schema and policy ordering.
- Supported NAT/offload behavior.
- Availability of a safe rollback path.
- Whether the vendor hardware flow cache can be safely invalidated.

A configuration must be rejected if it cannot be safely applied and rolled back on the target firmware.

## 9. `rtk_fc` and hardware offload

Firewall, NAT, WAN, and routing changes may leave existing connections in the Realtek hardware flow cache.

The backend must use a verified `rtk_fc` adapter to quiesce or invalidate affected offloaded flows where required.

The API must not report a configuration change as safely applied if stale offloaded flows could bypass the new policy.

If safe invalidation is unavailable, the backend must either disable the affected offload path using a verified mechanism or reject the change with `503`, `offload_invalidation_unavailable`.

Do not invent procfs paths, ioctls, netlink commands, or module parameters for `rtk_fc`. Discover the actual interface from BSP source and on-device probes.

## 10. Authentication throttling

The authentication service enforces both source-based and global rate limits.

The hash scheduler has exactly:

```text
Active password-verification workers: 1
Waiting password-verification requests: 1
Third outstanding request: reject with 429
```

A queued request has a finite wait deadline. Disconnecting clients are removed from the waiting slot.

A timed-out worker is terminated and reaped before the active slot is reused.

`X-Forwarded-For` is not trusted unless a specifically configured, authenticated reverse proxy is in use.

## 11. HTTP security headers

Production responses should use appropriate headers, including:

```http
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cache-Control: no-store
Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
```

Enable HSTS only when the deployed HTTPS configuration makes it safe.

The UI must not inject untrusted API values into HTML. Use safe DOM APIs and avoid inline script execution.

## 12. Versioning and compatibility

- `/api/v1` is the stable initial contract.
- Additive optional fields are permitted.
- Clients must ignore unknown response fields.
- Security-sensitive request schemas reject unknown fields.
- Breaking route, field, or semantic changes require `/api/v2`.
- The backend and UI must expose their compatible API version during startup.
- Vendor-specific implementation details remain behind adapters, not public JSON schemas.

## 13. Explicit exclusions from v1

The following are not part of the initial release:

- Unrestricted web shell or arbitrary command execution.
- Remote/cloud account management.
- Multi-administrator role management.
- Browser access to raw kernel memory or hardware registers.
- Public endpoints for direct `rtk_fc` control.
- Assumed hardware cryptography acceleration.
- Configuration changes without durable rollback protection.

A future `termd` service requires a separate security review and explicit feature enablement.

## 14. API acceptance criteria

The API is ready for release only when:

1. Every protected endpoint rejects expired sessions at exactly the server-side absolute deadline.
2. Telemetry streams close when sessions expire.
3. Authentication queue behavior is verified for one active, one waiting, and one rejected request.
4. CSRF and origin validation are enforced on all mutations.
5. Stale revisions and overlapping configuration transactions are rejected.
6. The default 90-second rollback works when the browser disconnects.
7. The rollback works when `configd` crashes.
8. An unconfirmed configuration is recovered after reboot.
9. `rtk_fc` policy changes are tested with pre-existing offloaded flows.
10. All API performance and memory gates in `constraint.md` pass on the actual RTL9607C hardware.

### Session administration

POST `/api/v1/auth/sessions` requires a valid session, matching origin and CSRF token. Send `action` (list, end, others or all) and `id` (the opaque identifier for end, empty otherwise). Each response lists remaining sessions without bearer tokens. Web policy uses the webaccess settings adapter. A lifetime change only affects new sessions. Single-session mode replaces earlier tokens on the next successful login. In two-session mode a third login is rejected.


## Configuration confirmation policy

The authenticated `recovery/router` adapter stores `seconds` in the persistent
configuration tree. The default is 90 seconds. Integers from 15 through 600
set the timeout. An explicit zero commits successful applies immediately
using the same durable commit function as manual confirmation. A policy
change itself always requires confirmation within 90 seconds. Invalid files
fall back to 90 seconds. Apply failures, watchdog timeouts and interrupted
transactions still use the independent rollback path. With immediate commit,
a valid but unreachable configuration can require local console recovery.


The authenticated diagnostic POST accepts `storage` for local UBI and UBIFS
accounting and `catalog` with a decimal offset for local XPKG inventory.
Neither triggers network synchronization. The `reboot` action requires
the literal target `confirm`, a valid session and CSRF approval. It invokes
the supervised clean reboot path and rejects pending configuration work.
The browser export contains supported public settings only. Restore imports
one reviewed section at a time using its current revision and normal apply
checks. Private keys, passwords and VPN profile secrets are excluded.

## Auxiliary processor telemetry

The optional snapshot field `rlx5281` stays separate from `cpus` and
the aggregate Linux CPU utilization. A null object means hardware status
is unavailable. The board's read-only `rlx5281_clock_khz` attribute
returns zero while the auxiliary core is disabled. Positive values
describe the configured clock and do not establish mailbox activity.
Utilization requires a valid, current `rlx5281_usage_permille` reading
from an auxiliary workload driver, in the range 0–1000. The base firmware
does not start an auxiliary workload or supply that optional counter.
The dashboard leaves gaps for missing observations. Only actual usage
samples count the auxiliary core as online.

## Performance and Ethernet telemetry

The settings adapter `performance/router` represents the single CPUFreq
policy shared by the four VPEs. Reads report the active governor, allowed
governors, ordinary frequency table in kHz, boost availability, requested
manual rate and effective limits. Actual clock, temperature and utilization
come from the existing telemetry stream so ordinary activity does not make
a review stale. Reads with `available=false` expose no controls.

A manual change uses `governor=userspace` and one listed `frequencyKhz`.
Supported presets include Normal Boost at 1400000 kHz and Super Boost at 1600000 kHz.
Both require explicit `boost=true` and end at reboot. The adapter reports
`turboAvailable` and `superBoostAvailable` independently from the kernel's
boost table. Super Boost requires a valid sensor reading below 67 °C at
admission. Each selection caps the policy at the chosen rate. The performance
governor also accepts either explicit boost target as its ceiling. Without
boost it uses frequencyKhz=0. Other automatic governors require zero and
boost off. All non-userspace governors require `timingValidated=true` after the operator has
checked timing on this build. This declaration does not run a hardware
test. Ordinary confirmed policies replay on boot only if the adapter can
validate them. A failed replay does not block network recovery.

Settings reads include `confirm_seconds` for the particular adapter. The
recovery policy always requires 90 seconds for confirmation. The status
response reports the current remaining time after apply.

Interface `ipv4_address` reports the interface's own address. Only the
bridge entry reports a bridge address. Physical links use current client
inventory with matching bridge port for peer IPv4. Multiple clients are
shown as a count. Missing counters are omitted. The four optional counters
are `rx_errors`, `tx_errors`, `rx_drops` and `tx_drops`.
