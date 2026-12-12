# Phoebus-SDK

**The shared runtime, networking and management layer for RTL9607C / RTL9607Cv2 routers.**

Phoebus-SDK turns the board-support work into an administrable router: supervised
services, persistent configuration and identities, a lightweight web console,
network policy, VPN integration and signed package updates. Its purpose is to
keep these pieces coherent across kernel upgrades while preserving the board's
hardware acceleration and limited memory budget.

[Active BSP](https://github.com/martiancomputer/PhoebusBSP-7) · [Persistence](docs/persistence.md) · [XPKG](xpkg/README.md) · [Branch guide](docs/development-branches.md)

[![Phoebus console resource monitor](https://raw.githubusercontent.com/martiancomputer/PhoebusBSP-7/main/docs/screenshots/resource-monitor.jpg)](https://github.com/martiancomputer/PhoebusBSP-7/tree/main/docs/screenshots)

*The shared management UI. Screenshot values are synthetic illustrations, not
hardware measurements. The [gallery](https://github.com/martiancomputer/PhoebusBSP-7/tree/main/docs/screenshots)
includes the sign-in, Traffic and radio settings screens.*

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

Existing valid host keys are retained. Ed25519 authentication and the integrated
Dropbear hybrid ML-KEM exchange are supported. Disable password authentication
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

The native services separate responsibilities:

| Service | Role |
| --- | --- |
| `mgmtd` | Supervisor, transaction deadlines, recovery and service coordination |
| `webd` | HTTPS, API and static UI delivery |
| `authd` | Authentication and absolute session lifetime |
| `statsd` | Shared read-only resource sampling |
| `configd` | Privileged typed configuration work |

Argon2id verification runs in an isolated worker, with **one active and one
waiting request**. Sessions expire after **900 seconds without sliding renewal**.
Disruptive configuration changes have a supervisor-owned apply watchdog and
**90-second confirmation window**. Recovery does not depend on the browser
remaining connected.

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
xpkg -S tcpdump
xpkg -Syu
xpkg firmware status
```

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
