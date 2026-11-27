# RAM-only first trial

This profile is explicitly a development/benchmark image, not a release that
has passed all of the physical-target gates in constraint.md.

- No NAND, UBI, eFuse or other persistent storage is programmed.
- The general configuration API returns 503 persistent_storage_unavailable. There
  are no accepted/prepared/applied transactions and no pretend durable journal.
- A separate RAM-only Home SSID adapter now supports name changes with typed
  authorization, a supervisor-owned 90-second confirmation timer, bounded apply
  and recovery. Its private RAM journal survives service restarts, not power
  loss. Reboot discards both confirmed and pending edits and restores image
  defaults. This does not satisfy or waive the production durable-config gates.
- The SSID adapter cannot change security, keys, routing, isolation or WAN.
- PUT /auth/password also returns 503. Initial root-console provisioning is a
  separate RAM-only bootstrap command; its acknowledgment never claims durability.
- Reboot discards bootstrap credentials, TLS keys and sessions. authd restart
  preserves the RAM verifier but revokes every session.
- HTTPS uses a per-boot self-signed P-256 certificate. Verify its fingerprint
  through the trusted SSH/console path before entering a password. This is not
  a production trust-enrollment mechanism. There is no HTTP password fallback.
- Management binds only the verified LAN bridge address/device, never WAN or
  a wildcard listener. The initial trial supports IPv4 management only.
- OpenWrt dependencies and termd are absent. rtk_fc remains untouched. Detection
  is reported separately from safe invalidation, which is not claimed.
- Boot IPC self-tests and PSS interfaces are enabled. Measurements initially
  remain UNMEASURED; host tests and supplied examples are not board results.

The read-only dashboard/authentication/telemetry trial allows validating the
actual process topology, HTTPS/KDF demand, memory, queue/cancellation behavior,
service activation, forwarding impact and session expiry before storage and
disruptive configuration work. Production durability, independent rollback,
reboot recovery and real offload policy-change tests remain unimplemented gates.
