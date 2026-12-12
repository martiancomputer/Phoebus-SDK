# RAM-trial router console

This is an embedded, LAN-only HTTPS console with the supplied responsive
six-tab presentation and the existing Argon2id login. The supplied stylesheet
is preserved byte-for-byte. Dashboard data comes from statsd; Wi-Fi configuration
metadata, bounded DHCP lease inventory, management service roster, conntrack
occupancy and accelerator mode come from read-only native adapters.

This is a RAM-only configuration trial. Native adapters cover Wi-Fi SSIDs,
security and credentials, radio channels and power, Home/IoT/Guest networking,
WAN, DNS, IPv6, static routes, CAKE, device rules, reservations, port forwarding,
WireGuard, Tailscale registration, system identity, NTP, LED modes and optional
services. SSH leases use separate key-only LAN ports 2230–2233. The WebShell
uses a dedicated unprivileged UID, a bounded PTY and a memory cgroup.

## Authenticated RAM configuration

The generic routes are `POST /api/v1/settings/read`,
`POST /api/v1/settings/apply`, `GET /api/v1/settings/transaction`,
`POST /api/v1/settings/confirm` and `POST /api/v1/settings/revert`.
An apply contains `component`, `target`, `revision`, `idempotency_key` and
`params`. Read results contain the stable public configuration and its revision.
Each accepted mutation invalidates cached revisions, including password-only
changes. Secrets stay in private router RAM and are excluded from read results.

The supervisor owns one transaction, a 30-second apply watchdog and a
90-second confirmation window. Snapshots and a recovery journal precede apply.
The bounded worker uses fixed executables and typed arguments. Configuration
service failure triggers recovery. Supervisor restart recovers pending RAM
state. A freshly authenticated administrator can confirm after a LAN address
change. The existing Argon2id login and absolute sessions of 15, 30 or 60 minutes apply.

Every confirmed configuration disappears on reboot. The image's configuration
returns after power loss. Persistent storage and production reboot-durability
gates require a later implementation and physical validation.

Policy-sensitive changes first select accelerator mode 4 and verify readback.
Inactive, unused WireGuard profile imports preserve the current offload state.
Successful policy changes retain CPU forwarding. Rollback restores the old
policy before restoring the previous accelerator mode. On-device testing must
verify that existing accelerated flows obey this quiescence path.

Tailscale pairing uses its root-only LocalAPI and an interactive authorization
link. Its keys and state live under `/run/tailscale`. Tailscale SSH stays disabled.
An optional exit-node configuration affects the router's egress. Per-device
selection must match the configured exit node. Account-wide peer management
opens the official Tailscale administrator console.

NTP starts as an outbound client by default. The pinned Mozilla CA bundle
supports Tailscale's HTTPS authentication. All VPN services start on demand.
The original development SSH service remains separate from expiring SSH leases.

Wi-Fi zones use separate VLAN-aware bridges with their selected internal
PVIDs and untagged wireless members. Home retains its native bridge mapping.
Physical LAN trunk assignment is unavailable. Radio power levels select
35%, 70% or 100% of the factory-calibrated power setting through the drivers'
RAM-only MIB, with readback and rollback of the previous percentage.

### Capability boundaries

- Home physical-port VLAN reassignment requires a verified vendor switch map.
- LAN router advertisements currently require DHCPv6 prefix delegation.
- Restricted Home-client policies require IPv6 forwarding to be disabled.
- Tailscale exit-node use requires the LAN-access exception for management.
- The isolated VLAN bridges serve their Wi-Fi zones. Physical LAN trunks
  require an explicit, verified port-assignment adapter.
- Disable IPv6 and SQM before changing the WAN interface or VLAN.
- WPS-button reassignment requires verified input-event mapping.
- Firmware flashing and bulk configuration restore require recovery support.
- Physical PTY isolation, SSH lease termination, forwarding-policy enforcement,
  radio behavior and target memory/performance gates require on-device tests.

The older SSID-only endpoints remain available for existing callers. Their
transaction controller shares the global mutation exclusion with the new guard.

The existing API names are preserved. Contract aliases include `/session`,
`/capabilities`, `/overview`, `/interfaces` and `/telemetry/events` under
`/api/v1`. The additional authenticated `GET /api/v1/ui/state` returns the bounded
read-only inventory, capabilities and unavailable-adapter reasons. Proposed
contract routes without a verified adapter are not silently emulated. Passwords
and Wi-Fi PSKs are never returned: a build-time allowlist exports only public
radio metadata and keeps hostapd configuration root-only.

Large assets are streamed through bounded output frames, without increasing
the IPC limit or buffering whole assets per connection. HTTP request storage
is allocated per active client and grows only within the existing limits.

## Compressed RAM programs and optional tools

BSP-7 keeps `/bin`, `/sbin`, `/lib` and `/usr` in a read-only SquashFS image in
RAM. `/etc`, `/run`, `/tmp` and `/var` remain writable RAM state. Linux needs
built-in loop and SquashFS/XZ support. A separate static BusyBox bootstrap mounts
the image before the ordinary s6 init, and supplies a console rescue shell on
mount/exec failure. The ordinary uncompressed staging tree is preserved.
Temporary development executables can run from `/tmp`; program directories are
intentionally read-only after boot. No flash partition is used for this storage.

Optional upstream tools are cross-built for MIPS32: WireGuard tools, iproute2
(`tc` and `ip-full`) and a reduced Tailscale combined daemon/CLI. Existing
BusyBox ntpd runs as an outbound client. WireGuard and CAKE are built into the
kernel. rtk_fc remains a loadable module. Tailscale does not auto-start or inherit keys,
VPN routing is not enabled, and CAKE requires explicit opt-in so that installing
`tc` cannot unexpectedly change forwarding. Tailscale's reduced build retains
OS routing and NAT traversal, not every desktop or cloud integration.

Compressed program size is an artifact measurement, not a live RAM benchmark.
Keep reporting `MemTotal - MemAvailable` and measure the below-110-MiB idle goal
on the flashed board; do not subtract file cache or the KDF to make that number
appear smaller. Active Argon2id authentication still needs its working memory.

This is a **development image for physical benchmarking**, not a release with
all acceptance gates passed. Read [TRIAL.md](docs/TRIAL.md) and the normative
[constraints](docs/constraint.md), [API](docs/API.md) and
[architecture](docs/architecture.md).

## First boot

Use the existing trusted SSH or serial console, become root, then run:

```sh
mgmtctl password
mgmtctl fingerprint
```

Enter the new management password twice at the prompt (12–256 UTF-8 bytes).
Do not pass it through argv, environment variables, shell history or a file.
There is no built-in/default web password and SSH credentials are not reused.

Open `https://<router-LAN-IPv4>/`. Verify the per-boot certificate's SHA-256
fingerprint against the trusted console/SSH result before entering a password.
The certificate is self-signed; it is not production trust enrollment. Its
test validity range accommodates an unsynchronized router clock; session and
worker deadlines use CLOCK_BOOTTIME, not that wall clock. There is no plaintext
HTTP login fallback, HSTS enrollment, WAN listener or reverse-proxy trust.

Reboot discards management credentials, TLS keys and sessions. authd restart
retains the RAM verifier but revokes all sessions and closes the web process.
Root-console password replacement also revokes sessions. The HTTP password-
change endpoint returns 503 because durable replacement is unavailable.

## Monitoring

CPU/user/system and per-VPE percentages come from counter deltas, not load
average. Memory comes from meminfo. Used memory is MemTotal minus MemAvailable;
Cached overlaps other accounting and must not be added to Used/Available.
Load averages are shown separately and do not imply CPU utilization.

Network counters come from allowlisted Linux interfaces. Hardware-offloaded
traffic may not be represented identically by every Linux netdev counter; no
guessed correction is applied. Rates are null after reset/recreation or until
a valid interval exists. History is bounded to the last 120 observed seconds
in browser memory only. Pausing or hiding the tab closes its telemetry stream.

LAN ports show the LAN bridge IPv4 only when actual bridge membership is
confirmed, explicitly labelled `LAN bridge`. WAN shows its own IPv4. IPv6 and
MAC addresses are never address fallbacks. Ports do not acquire invented,
independent IPv4 addresses merely because a cable is connected.

SoC temperature uses the existing read-only rtl9607c hwmon provider. CPU
frequency and interface speed use standard sysfs providers only. Unavailable
providers display n/a, not hardcoded specifications. Radio temperature, power
consumption and hardware crypto acceleration are not fabricated.

## Processes and trust

The five service entry points share one executable inode so its read-only
pages can be proportionally shared: mgmtd, webd, authd, statsd and configd.
They are separate fork/exec processes, not threads or wrappers around a single
privileged HTTP parser. The KDF worker is a separate minimal executable.

- mgmtd: root guardian/activation; retains only CHOWN, KILL, SETUID, SETGID and
  NET_ADMIN and NET_RAW capabilities, plus no_new_privs. NET_RAW is needed to bind the listener
  specifically to the LAN device. It never parses HTTP or passwords.
- webd/authd/statsd: dedicated UIDs, no supplementary groups or capabilities.
- configd: dedicated unprivileged UID. The supervisor independently authorizes and
  validates mutations before launching a bounded apply worker.
- KDF worker: private inherited channel, one job, parent-death signal, bounded
  CPU/address space, positive nice/SCHED_BATCH, syscall allowlist. No file opens,
  socket creation, arbitrary commands or plugin loading during hashing.

The runtime socket directories are protected; accepted connections are checked
with SO_PEERCRED and registered service PID/UID. There are no caller-supplied
identity fields. Connected service sockets are not passed between services.
The reviewed activation exception is the supervisor passing the listening TCP
FD and read-only certificate/key FDs to its own web child; the auth parent also
passes a newly created private worker channel to its own child. No unrelated
process receives those descriptors. SCM_CREDENTIALS is not required per packet.

Boot tests both socketpair creation credentials and connect-time credentials
after a child identity drop. The direct s6 mgmtd service signals readiness
before network activation; the RAM trial's bounded wait fails open for normal
router networking if management cannot start. No network service depends on
continued management survival, and no pending network transaction exists in
this profile. Stopping management must not change forwarding or offload state.

## On-device measurement

As root, capture raw measurements into RAM and export them before reboot:

```sh
umask 077
mgmt-bench 300 > /tmp/management-benchmark.jsonl
```

The native observer enumerates the management executable inodes, including
temporary control/measurement helpers, not just a hand-picked resident list.
It samples PSS at approximately 100 ms, preferring smaps_rollup for totals and
using smaps to identify only `[anon:argon2-work]`. Only that mapping's resident
PSS is subtracted, never its virtual size or the entire worker. If protected
processes cannot be observed, the result is incomplete, not a pass. Page tables
are reported separately and an overhead-inclusive sample is also provided.
The observer's own PSS is included. Do not replace executables during a run.

CPU is expressed as a percentage of one core. Backend, KDF and measurement-tool
CPU are separated; sampled accounting can miss short-lived exit tails. Review
instrumentation overhead, increase sample instrumentation if peaks are missed,
and use the full physical-device methodology before accepting release gates.
`UNMEASURED` release status is intentional, even when an observed PSS sample
fits. Fill operator-required board/topology/generator/offload metadata.

Repeat: idle, first TLS activation, two dashboards, four streams, active+queued
logins, and extended sessions. Use actual successful login samples, meaningful
sample counts and independent traffic generators. Server-Timing separates
response generation, KDF execution and queue wait. Bounded structured logs
record request IDs and completion times without secrets. Host timings are not
RTL9607C benchmark results. No forwarding-throughput figure is claimed here.

For the matching baseline, stop the entire subtree without changing the kernel
or offload state: `s6-svc -d /run/service/mgmtd`. Restart with `s6-svc -u`.
Compare at least 95% baseline throughput as specified, not offloaded versus
software-only runs. Record failures and all unimplemented/pending release gates.

## Development checks

`make` accepts CC/STRIP, OPENSSL_PREFIX and the pinned ARGON2_DIR. Firmware
integration verifies the upstream Argon2 origin, exact revision and clean tree;
only its selected C files are compiled, not upstream build scripts.

```sh
sh tests/run.sh
sh tests/settings.sh
sh tests/network.sh
sh tests/administration.sh
sh tests/terminal.sh
python3 tests/tailscale.py
MGMT_UI_QA=1 python3 tests/integration.py
```

The host-only test profile runs from an isolated temporary root/loopback port.
It must never ship in firmware. Host tests cannot validate the production
dedicated-UID isolation or target performance; the boot/target checks remain
mandatory. The browser test uses a fresh isolated profile and synthetic UI
fixtures for layout/address assertions; those readings are not production data.

New management C sources are GPL-2.0-or-later. The Argon2 reference and OpenSSL
retain their upstream licensing; no vendor source is relicensed by this work.

## Target identity and AP-transition regression checks

The root supervisor joins the management group before dropping DAC override.
Authentication sockets retain dedicated ownership and group-only access.
The accelerator mode control is root-writable so the restricted apply worker
can quiesce and restore offload. The real-UID regression fixture in
`tests/identity.c` checks cross-UID socket access and read-only-file rejection
with the production capability set. It requires a root test environment.

An AP stopped by hostapd can return to station mode. The adapter selects AP
mode while the interface is down before attaching its bridge. The policy
fixture checks this order. A missing power-control ioctl preserves the existing
power setting while channel and width configuration remain available. The
kernel provides a capability-checked native MIB hook for the power controls.

## VPN and policy failure handling

UI profile imports store disabled WireGuard configurations. Enabling a profile
is a separate reviewed operation. An unused client profile activation changes
its interface configuration. Device-route bindings and server configuration
invoke forwarding-policy reconciliation.

The policy compiler validates its netfilter tables before installing the
forwarding guard. IP sets are created without clearing active contents before
validation, then flushed under the guard. Routing cleanup skips absent FIB
tables. The rules use the conntrack DNAT state match. Home bridge forwarding
has an explicit local allowance after device-specific restrictions.

A failed transaction reports its failure classification. Recovery retains its
snapshot and offers Retry rollback. Tailscale reports configuration recovery
required while that state is locked, with transaction busy reserved for an
active operation. Successful recovery releases the configuration lock.

`tests/vpn-network.sh` uses a private user, mount and network namespace with
real host WireGuard, iproute2 and nft-backed iptables tools. It checks inactive
imports, interface activation, WAN default-route preservation, setconf failure,
policy failure after the guard, rollback and IPv6 address-overlap rejection.
Service control and bridge-netfilter sysctl writes are substituted in that
fixture. Target legacy-netfilter behavior and remote VPN handshake validation
require the custom firmware on the board.

## Web radio tuning

Radio Advanced exposes the requested channel width and TX power on each band.
The widths are 20/40 MHz for 2.4 GHz and 20/40/80 MHz for 5 GHz. Power supports
35/70/100 percent presets and custom integer percentages from 1 through 100.
Changing the numeric power field selects Custom. Other radio edits preserve
the exact existing power unless a power change is explicitly selected. The
adapter snapshots and restores the original percentage and verifies readback.

The manual channels are 1/6/11 and 36/44/149. Auto and DFS choices are marked
unavailable pending coordinated ACS/CAC handling within the transaction timing
contract. The current hostapd build uses fixed channels. Requested HT40 can
negotiate HT20 through standard coexistence behavior.
