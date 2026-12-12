# Phoebus-SDK

**The shared userspace, network services and management console for RTL9607C and RTL9607Cv2.**

The SDK connects the Linux board port to the controls an administrator uses.
For example, a route change in the topology map travels through the authenticated
API, a typed configuration adapter and a supervised transaction. The router
can roll it back even if the browser loses its connection.

**Management UI 1.16** · **BSP-7 firmware 1.47** · **s6 / s6-rc** · **XPKG**

[Build with BSP-7](#build-and-validation) · [Source map](#what-lives-here) · [Persistence](docs/persistence.md) · [XPKG](xpkg/README.md) · [Branch guide](docs/development-branches.md)

[![Topology in Phoebus Management](https://raw.githubusercontent.com/martiancomputer/PhoebusBSP-7/main/docs/screenshots/topology.jpg)](https://raw.githubusercontent.com/martiancomputer/PhoebusBSP-7/main/docs/screenshots/topology-4k.jpg)

*The shipped topology editor with illustrative clients and routes. [Browse all 11 screenshots in 4K](https://github.com/martiancomputer/PhoebusBSP-7/tree/main/docs/screenshots).*

## What's in firmware 1.47

| Area | Runtime behavior | Start here |
| --- | --- | --- |
| Observation | Per-VPE traces, temperature, traffic history, hardware flows and client topology | [UI](management/ui/) · [Inventory](management/inventory.c) |
| Radio controls | Read driver controls even when beamforming is off. A shared PHY query supplies channels and capabilities. | [Wireless adapter](management/wireless.c) |
| Remote access | Configure Tailscale inbound policy separately from route advertisements. Web, admin SSH and root SSH have separate permissions. | [Tailscale](management/tailscale.c) · [SSH policy](management/ssh-policy.h) |
| CPU policy | One shared policy, frequency and governor readback, independent timer checks and opt-in boost | [Performance adapter](management/performance.h) |
| DNS and queues | Optional AdGuard Home with dnsmasq, plus CAKE/SQM with coordinated offload changes | [DNS integration](management/docs/adguard.md) · [Network adapter](management/network.c) |
| Maintenance | Physical NAND allocation, searchable signed package index, service controls, settings restore, rollback and restart | [Storage](management/maintenance.h) · [Catalog](xpkg/catalog.c) |

<table>
<tr>
<td width="50%"><a href="https://raw.githubusercontent.com/martiancomputer/PhoebusBSP-7/main/docs/screenshots/tailscale-4k.jpg"><img src="https://raw.githubusercontent.com/martiancomputer/PhoebusBSP-7/main/docs/screenshots/tailscale.jpg" alt="Tailscale in Phoebus Management" /></a><br/><strong>Tailscale</strong><br/>Manage peers, route advertisements, exit nodes and incoming connections independently.</td>
<td width="50%"><a href="https://raw.githubusercontent.com/martiancomputer/PhoebusBSP-7/main/docs/screenshots/access-ssh-4k.jpg"><img src="https://raw.githubusercontent.com/martiancomputer/PhoebusBSP-7/main/docs/screenshots/access-ssh.jpg" alt="Access &amp; SSH in Phoebus Management" /></a><br/><strong>Access &amp; SSH</strong><br/>Set session limits and choose which accounts may connect over the tailnet.</td>
</tr>
</table>

## Project direction

The goal is an understandable, maintainable Linux router system:

- Preserve hardware forwarding performance while making ownership, tunnel
  transitions and policy changes correct.
- Keep configuration, administrative files, SSH keys, VPN identity and installed
  packages across routine firmware upgrades.
- Use event-driven native services with bounded memory, queues and deadlines.
- Make changes reviewable, recoverable and observable through the web console
  and standard administrative tools.
- Build from pinned inputs, validate complete artifacts and distinguish host
  regressions from physical-device acceptance.

This repository is independent of OpenWrt. The runtime uses s6/s6-rc; it does not
rely on procd or UCI. Vendor-driver integration remains part of the current
system. Moving toward upstream interfaces does not mean replacing unverified
hardware behavior with assumptions.

## How the repositories fit together

| Repository | Responsibility | Status |
| --- | --- | --- |
| **Phoebus-SDK** | Shared vendor sources, rootfs, services, management, networking and XPKG | Active; default branch `master` |
| [PhoebusBSP-7](https://github.com/martiancomputer/PhoebusBSP-7) | Linux platform port, kernel-version adaptations, target configuration and image assembly | Active; current integration targets Linux 7.4-rc5 |
| [uboot-rtl9607c](https://github.com/martiancomputer/uboot-rtl9607c) | Modern U-Boot board port, recovery and bootloader work | Separate project and installation workflow |
| [PhoebusBSP-6](https://github.com/martiancomputer/PhoebusBSP-6) | Historical Linux 6.18 board bring-up | **Retired / end of life** |

Each BSP pins an exact SDK commit as a Git submodule. Updating this repository's
`master` does not silently change an existing BSP checkout or installed router.
Publish shared changes here first, then deliberately advance a consuming BSP's
pin with the appropriate build and hardware checks.

## What lives here

| Component | Responsibilities |
| --- | --- |
| [`vendor/`](vendor/) | Shared Realtek network, wireless, platform and header snapshots |
| [`rootfs/`](rootfs/) | BusyBox rootfs, persistent-storage initialization, service definitions, SSH and shutdown integration |
| [`s6/`](s6/) and [`s6-hpd/`](s6-hpd/) | Supervision build and kernel-uevent integration |
| [`gpio/`](gpio/) | Event-driven LED/button daemon and bounded control interface |
| [`management/`](management/) | Native HTTPS/API backend, authentication, telemetry and typed configuration adapters |
| [`access-guard/`](access-guard/) | Source-based admission controls and temporary blocks for management traffic |
| [`management/ui/`](management/ui/) | HTML, CSS, JavaScript and local SVG instruments |
| [`xpkg/`](xpkg/) | Signed package repositories, immutable package generations and kernel firmware updates |
| [`net/`](net/) and [`ap/`](ap/) | Networking and access-point build/integration material |
| [`tests/`](tests/) | Host regressions for boot, persistence, services and wireless behavior |
| [`docs/`](docs/) | Runtime designs, operational guidance and verification boundaries |

The principal hardware target has four logical MIPS32r2 VPEs, 256 MiB physical
RAM, four LAN ports, a separate WAN SerDes/PHY path, RTL8192F 2.4 GHz and
RTL8832BR 5 GHz radios, and SPI-NAND. Exact board revision, RF calibration and
storage layout remain important; the SDK is not a universal Realtek firmware.

## Runtime and boot

Persistent configuration is established before normal services consume it:

```text
Bootloader → Linux + initramfs → storage and rootdata validation
  → persistent configuration and identity → critical service validation
  → s6-rc database in RAM → supervised router services
```

The service graph allows independent work to proceed in parallel. WAN has its
own startup path rather than waiting for every LAN alias. Forwarding stays
blocked until policy restoration is complete. AP launch, DHCP readiness and
Internet readiness are measured separately.

Runtime supervision state, sockets, PID files, transient resolver state,
temporary files, telemetry and volatile logs remain in RAM. Failure to mount
required persistent storage enters explicit recovery instead of silently
starting a disposable configuration. See [boot and clean shutdown](docs/boot-and-shutdown.md).

## Persistent administration and SSH

Schema-2 persistent installations maintain the administrative configuration tree,
including networking, firewall, wireless, DHCP/DNS, hostname, account files, GPIO
configuration and s6 definitions. Home directories have persistent backing too.
Firmware executables are not exposed through an unrestricted writable overlay.

SSH configuration and keys have a single authoritative persistent location:
`/ssh` and `/etc/dropbear` are backed by `/data/ssh`. Edit `/ssh/server.conf` to
configure the listener and authentication policy, then use `ssh-reload` to
validate and apply it. Dropbear and the IPv4/IPv6 ingress policy consume the same
validated configuration. The deployment default port is **20001**.

The BSP-7 Dropbear build retains valid supported host keys and disables RSA.
Ed25519 and the composite ML-DSA-44 + Ed25519 signature path are distinct from
the ML-KEM/X25519 key exchange. Composite authentication requires a compatible
client. Disable password authentication
only after verifying persistent key-based access. Expiring management SSH leases
retain their separate restrictions.

Administrators can also change persistent service definitions and scripts.
`service-reload` validates and recompiles the runtime service database, with
recovery behavior for invalid modifications. Read the
[persistence and SSH guide](docs/persistence.md) for paths, durability, migration,
permissions and recovery details.

## Management console

The console groups tools into **Observe**, **Configure** and **Maintain**. It
uses local assets, ordinary DOM/SVG rendering and a shared telemetry stream.
There is no external font or CDN dependency.

The LAN listener serves HTTPS on **443**. The optional tailnet listener binds
to the Tailscale interface. The supervisor owns the sockets and hands connections
to a separate web process. [Access validation](management/docs/access-validation.md)
documents per-source budgets and test coverage.

<table>
<tr>
<td width="50%"><a href="https://raw.githubusercontent.com/martiancomputer/PhoebusBSP-7/main/docs/screenshots/login-4k.jpg"><img src="https://raw.githubusercontent.com/martiancomputer/PhoebusBSP-7/main/docs/screenshots/login.jpg" alt="Sign in in Phoebus Management" /></a><br/><strong>Sign in</strong><br/>The local management console uses a self-signed HTTPS certificate and Argon2id authentication.</td>
<td width="50%"><a href="https://raw.githubusercontent.com/martiancomputer/PhoebusBSP-7/main/docs/screenshots/terminal-4k.jpg"><img src="https://raw.githubusercontent.com/martiancomputer/PhoebusBSP-7/main/docs/screenshots/terminal.jpg" alt="Terminal in Phoebus Management" /></a><br/><strong>Terminal</strong><br/>The optional WebShell runs under a dedicated unprivileged account.</td>
</tr>
</table>

### Management processes

| Service | Role |
| --- | --- |
| `mgmtd` | Supervisor, transaction deadlines, recovery and service coordination |
| `webd` | HTTPS, API and static UI delivery |
| `authd` | Authentication and absolute session lifetime |
| `statsd` | Shared read-only resource sampling |
| `configd` | Session checks and dispatch of typed requests to the supervisor |

The isolated Argon2id worker accepts one active verification and one waiting
request. Absolute session lifetimes are configurable at 15, 30 or 60 minutes.
The router owns the apply watchdog and rollback timer. The default confirmation
window is 90 seconds. Administrators can choose 15–600 seconds or disable
confirmation in **Maintain → System**. Changing that policy itself requires
confirmation.

The **20 MiB combined backend PSS ceiling** remains an acceptance requirement,
with only an identifiable temporary Argon2id working region eligible for
exclusion. It is not a benchmark claim about every current workload. See the
[API](management/docs/API.md), [architecture](management/docs/architecture.md)
and [constraints](management/docs/constraint.md) for the contracts.

## Networking and wireless

Shared adapters cover WAN/LAN, DHCP/DNS, firewall and device policies, zones,
WireGuard, Tailscale, radio configuration and optional traffic shaping. Availability
must follow the target hardware and kernel capabilities.

Hardware acceleration is retained. Policy changes quiesce offload before apply;
confirmation restores the selected mode where appropriate. DHCP binding changes
refresh per-device policy through bounded event-driven work. Conntrack identity
and reference ownership are checked across tunnel and shortcut boundaries.
See [conntrack ownership](docs/conntrack-ownership.md).

The 2.4 GHz and 5 GHz radios use different driver stacks. Channel selection,
requested versus operating width, transmit power and station capabilities must
be validated independently. Regulatory restrictions, coexistence and client
behavior affect the result. [ACS behavior and limits](docs/wifi-acs.md) are
tracked explicitly; an advertised capability is not a completed hardware test.

CAKE/SQM requires packets to traverse the shaping path. Hardware offload and
shaping behavior must be evaluated together rather than assuming all accelerated
traffic passes through a software qdisc.

## Packages and firmware updates

XPKG authenticates repository metadata and packages before activation. Immutable
generations provide bounded publication and package rollback. Persistent images
keep installed package state under `/data/xpkg`; explicit ephemeral trials remain
supported. The `rpk` alias and existing signature formats remain compatible.

```sh
xpkg -Q
xpkg -Sy
xpkg catalog 0
xpkg -Syu
xpkg firmware status
```

`xpkg -Sy` refreshes the signed index. The **Packages & updates** view searches
the cached catalog locally. `xpkg -Syu` also upgrades installed packages.

Signed firmware downloads and installations are separate commands. The updater
checks board/ABI compatibility, validates the existing target volume, writes the
static kernel volume and verifies full SHA-256 readback. Rootdata, saved
configuration and identities remain separate. It does not format NAND,
repartition storage or install U-Boot.

The single-kernel layout has **no automatic A/B firmware fallback**. An interrupted
kernel update can require RAM recovery. Read [XPKG's commands and firmware
safeguards](xpkg/README.md) before using the installer. A UI package can replace a
complete validated asset bundle without rebuilding the kernel.

## Build and validation

Build a deployable image through the active BSP so the kernel, modules, userspace,
firmware and SDK pin are assembled together:

```sh
git clone --recurse-submodules https://github.com/martiancomputer/PhoebusBSP-7.git
cd PhoebusBSP-7
git submodule update --init --recursive
./build.sh
```

See the [BSP build guide](https://github.com/martiancomputer/PhoebusBSP-7#build)
for host prerequisites, versioned output names and compression choices. The
SDK's standalone rootfs builder is a component build, not an independently
complete router image. See [userspace integration](docs/userspace.md).

Useful focused host checks include:

```sh
node management/tests/radio-features.mjs
node management/tests/performance-ui.mjs
python3 management/tests/tailscale.py
node management/tests/traffic.mjs
node management/tests/csrf-refresh.mjs
node management/tests/radio-channels-ui.js
sh management/tests/settings.sh
sh management/tests/wireless-policy.sh
```

The C checks use host AddressSanitizer/UBSan and require a suitable compiler and
OpenSSL development libraries. Kernel-specific ownership and NAND tests live in
the BSP. A passing host regression or successful cross-build does not replace
physical forwarding, radio, power-loss, upgrade and long-duration tests.

## Branches and maintenance

**Use `master` for shared development.** The three remote `codex/*` branches are
historical integration/backport branches. Their relationship to the default
branch, and the reason Git ancestry can still show a squash-integrated branch as
unmerged, are explained in the [branch guide](docs/development-branches.md).

Keep kernel-version-specific changes in BSP overlays. Do not publish credentials,
private keys, real client identities, local captures or machine-specific build
configuration. Component licenses and vendor firmware redistribution requirements
continue to apply; extracting or compiling a binary does not establish permission
to redistribute it.
