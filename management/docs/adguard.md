# AdGuard Home integration

Selected release: **v1.0.2**, released 2026-12-07. The build helper retrieves
only the official big-endian Linux MIPS soft-float artifact and verifies its
pinned SHA-256 before extraction. It validates ELF class, endianness and MIPS
machine type. It does not execute the target artifact on the build host.
The binary is 38,666,431 bytes; neither this footprint nor the embedded upstream
frontend has yet been reduced. Firmware staging is explicit and optional: set `ADGUARD_HOME=1` and pass a staging root to `tools/build-adguard.sh`. It is never enabled at build time. The official binary exceeds the existing 24 MiB XPKG expanded-package bound; that bound and its ABI rules remain unchanged. A signed XPKG package has not been produced.

Sources: [release](https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.2),
[release API](https://api.github.com/repos/AdguardTeam/AdGuardHome/releases/tags/v1.0.2),
[pinned API schema](https://github.com/AdguardTeam/AdGuardHome/blob/v1.0.2/openapi/openapi.yaml).

## Lifecycle and ownership

The opt-in s6 service starts the existing engine. Provisioning creates private
`/etc/adguard/AdGuardHome.yaml` only when absent; API mutations retain the rest of
its configuration. The web API binds loopback port 3001. Initial DNS binds
loopback port 5353. The broker connects to the fixed loopback endpoint with a
1.2 second total exchange deadline and bounded buffers. Browser requests cannot
supply URLs, HTTP headers or shell commands. The engine has no separate API password. Before it starts, a fail-closed mangle OUTPUT owner rule drops non-root loopback TCP connections to port 3001. The tracked kernel enables `CONFIG_NETFILTER_XT_MATCH_OWNER`; missing kernel support, userspace owner extension or rule insertion prevents startup. Normal filter/NAT reloads preserve this mangle rule. Before sending any API request, the broker also verifies the connected server-side socket is owned by root in `/proc/net/tcp`, preventing an unprivileged process from squatting the port during engine downtime. Root remains a trusted administrator. Actual target packet enforcement must still be exercised after boot and policy reload.
The browser's Phoebus authentication and settings transaction authorize changes.

Dnsmasq retains client-facing DNS port 53 and policy/ipset integration. When
enabled, its generated configuration omits the manual catch-all upstream
fragment and forwards ordinary queries to the engine; existing zone and policy
fragments remain. Native DNS upstream editing is rejected while AdGuard owns
upstream resolution. Existing domain-specific dnsmasq server rules may route
those specific queries separately, and must be reviewed on target. DHCP remains
owned by existing udhcpd scopes. The engine's DHCP API is read-only to prevent
conflicting leases. IPv6 DNS and interception paths require hardware validation.

Settings changes snapshot the complete private engine YAML, enabled marker and
memory target in the existing transaction. Rollback first stops the engine and waits for it to exit, then restores these and restarts both services. This prevents a timed-out subscription request from overwriting the restored YAML. Engine configurations up to 1 MiB are privately snapshotted: the existing settings snapshot handles small files, and a bounded local snapshot handles larger YAML without sending it over IPC or to the browser. A 70,000-byte configuration rollback is covered by the sanitizer test. Larger files fail rather than truncate; lifecycle readback reports the current configuration size and native editing ceiling. Runtime API mutation
errors fail the transaction. Lifecycle apply waits for the previous process to exit and checks the local status API before redirecting dnsmasq. Effective DNS forwarding and recovery still require hardware validation.

Persistent installations retain configuration in the existing persistent `/etc`
mount and engine data in `/data/adguard`. RAM installations use `/run/adguard`;
the UI retains the platform's temporary-change warning. An upgrade must preserve
both private configuration and the engine work directory; destructive migrations
have not been tested. Existing externally provisioned engine YAML must retain
loopback-only DNS binding and disabled DHCP before enabling this integration.

## Feature-parity checklist

All entries refer to upstream v1.0.2. Native pages offer structured controls for protection, subscription add/remove, custom rules and exceptions, upstream DNS and rewrite add/delete. The remaining resources offer live JSON readback and reviewed advanced JSON requests using the existing Phoebus panel, typography, control and transaction components. Full form parity with the upstream UI remains incomplete.

| Upstream feature | Native integration | Remaining work |
| --- | --- | --- |
| Engine lifecycle / protection | Enable, disable, protection state and timed protection API | Effective service health confirmation |
| Filtering subscriptions | Read, add, update, remove; filtering settings | Refresh-now, check-host and dedicated list editor |
| Custom rules and allowlist exceptions | Engine rule replacement API and rule readback | Large-rule pagination and dedicated editor |
| Client policies | List, add, update, delete | Search and identity-oriented forms |
| DNS rewrites | List, add, delete | Update and global rewrite-settings forms |
| Upstream DNS / encrypted upstreams | DNS configuration API including engine-supported encrypted upstream strings | Dedicated validation/help and upstream test API |
| DNS cache / rate limits / blocking / DNSSEC | Engine DNS configuration resource | Dedicated individual controls |
| Query log | Live read, 10 entries; configured logging resources | Cursor pagination, search and clear action |
| Statistics | Live read and resource configuration | Charts and reset action |
| Blocked services / scheduling | Blocked-services settings and schedule API | Dedicated weekly schedule editor and catalog |
| Safe Search | Live state and settings API | Dedicated provider toggles |
| Safe Browsing and parental protection | Not integrated | State, configuration and controls |
| DNS access policies | Read and update API | Dedicated client/network editor |
| Inbound DoH / DoT / DoQ / TLS certificates | Not integrated | Secret-safe TLS forms and listener/firewall coordination |
| DHCPv4 / DHCPv6 | Engine status only; udhcpd remains owner | Explicit ownership handover, leases and reservations |
| Engine users / language / themes / profile | Phoebus UI handles authentication and presentation | Account migration policy; upstream profile API intentionally absent |
| Setup / automatic engine updates | Pinned package and first-provisioning lifecycle | Signed upgrade workflow and migrations |
| Apple mobileconfig / discovery / version checks | Not integrated | Optional native exports and discovery policy |
| Filtering refresh / query classification helpers | Not integrated | Bound asynchronous jobs and response forms |

## Resources and acceptance

The explicit 16–128 MiB Go memory setting is a **soft runtime target**, not an
RSS ceiling. There are no silent changes to lists, retention, query logging,
statistics, workers or configured behavior. Log and statistics resource controls
are exposed as engine API configuration. Oversized API responses produce a bounded response explaining the 8 KiB limit; no truncated document is presented as complete. Public responses recursively hide upstream settings, subscription URLs, credentials and URL-shaped strings, including provider identifiers embedded in URL paths. Upstream editing is write-only and requires an explicit replacement; masked values are never submitted as replacement configuration.

Local verification used the SHA-256-verified official host artifact, with an
isolated temporary configuration and loopback DNS port. Its generated config
passed `--check-config`; 13 read endpoints returned valid JSON, and protection
mutation read back effectively disabled. The MIPS artifact was verified and
inspected, not executed. Request/endpoint validation is covered by the native
ASan/UBSan test. These checks do not establish target RAM use or DNS performance.

Before enabling in a release, measure identical lists, history, client policies
and traffic with and without the engine. Record installed and resident size,
idle/peak RSS, CPU, DNS median/p95/p99 latency, forwarding impact, reboot/reconnect,
rollback and upgrade persistence. Exercise each advertised mutation against the
pinned engine. Test list-update peaks and query-log/statistics growth. Report the
hardware workload ceiling, OOM/restart behavior and any feature gaps directly;
do not count cache drops or shortened history as memory savings.

The 1.42 local build including the guard and engine measured 39,926,831 bytes
as a complete legacy kernel image. The 1.41 baseline was 29,599,285 bytes.
The 10,327,546-byte difference includes all changes. A compressed image
size comparison cannot establish the running memory cost. The image fits
the 48 MiB static kernel volume. Hardware cold boot, memory pressure and
DNS latency remain unmeasured.

## Engine acceptance

The three upstream fixes are present from
[0.107.73 for h2c](https://github.com/AdguardTeam/AdGuardHome/security/advisories/GHSA-5fg6-wrq4-w5gh),
[0.107.75 for the DoQ state issue](https://github.com/AdguardTeam/AdGuardHome/security/advisories/GHSA-xgx4-4h9w-53pv)
and [0.107.76 for shared DoQ budget starvation](https://github.com/AdguardTeam/AdGuardHome/security/advisories/GHSA-73vv-3434-p64c).
The BSP checks the selected archive and the extracted executable separately.
Reused rootfs trees undergo the executable check before packing too. The
approved binary uses dnsproxy v0.87.0. These checks cover the pinned firmware
artifact. They cannot certify unrelated future builds or administrator-installed
replacements.

## Split engine packaging

For the 1.44 package variant, build the reviewed MIPS engine with
`tools/build-adguard.sh` and create the signed engine package with
`tools/build-adguard-package.py`. The engine executable stays byte-identical
inside a fixed, read-only SquashFS payload. The build checks the executable
and pins the digest of the compressed volume. The service holds the XPKG
generation lock while checking that digest and mounting the volume. Its
finish script releases the mount. Existing firmware builds with the approved
inline executable continue to work.

Install the signed package before a firmware change on a system with filtering
enabled. Keep the package installed while DNS depends on it. Missing or
untrusted engine files must not trigger unfiltered fallback. Test loop mount,
DNS resolution, service restart and clean shutdown on target before release.
