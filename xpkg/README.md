# XPKG package manager

XPKG implements the RTL9607C package manager as an independent C command-line
program. Persistent images keep packages in `/data/xpkg`, projected at the
compatible `/run/rpk` path; RAM trials use a bounded 24 MiB tmpfs. Existing
signed RPK formats, signature domains, trust paths and repositories remain
compatible. `rpk` is retained as a command alias.

## Commands

```
xpkg -S tcpdump
xpkg -S --ephemeral tcpdump
xpkg -Se tcpdump
xpkg -Syu
xpkg -Sy
xpkg -Ss tcpdump
xpkg -U ./tool.pkg.tar.zst
xpkg -U --preview ./tool.pkg.tar.zst
xpkg -Q
xpkg -Qi tool
xpkg -Qo /usr/local/bin/tool
xpkg -Qk tool
xpkg -Rns tool
xpkg rollback
xpkg repo http://<repository-host>:<port>
xpkg trust update ./authorization ./authorization.sig
xpkg firmware status
```

Package installation persists when `/etc/persistent-config-required` is present.
Extracted files and directories are synced before atomic generation publication.
Without that marker, package installations remain ephemeral. Signed firmware
installation requires persistent schema-2 configuration and updates only the
existing static kernel volume; see the firmware upgrade commands below.

A UI package installs all six assets under `usr/local/share/router-mgmt`.
The web server selects a complete bundle from one immutable package. Missing,
invalid or escaping assets retain the complete base UI. UI updates use the
existing authenticated API and require an authorized package signature.

The trial image includes a signed precompiled demo:

```
xpkg -U /usr/share/rpk/trial/rpk-demo-1.0.pkg.tar.zst
rpk-demo
xpkg -Qk rpk-demo
```

A repository URL configured with `xpkg repo` lives in RAM. An empty base-image
repository configuration permits offline local installs. Signed HTTP downloads
are supported. One authenticated snapshot supplies all dependency candidates
for a repository transaction. `-Sy` refreshes metadata, and subsequent install
operations authenticate a fresh snapshot again.

## Transactions and services

Packages are authenticated before extraction. Content streams into inaccessible
incoming store directories. ABI, ELF, ownership, MTREE and dependency checks
precede generation activation. Each immutable generation contains package IDs,
versions, ABI information, installation reasons, source snapshot sequence,
file ownership/hash records, a command/library/data projection and service
manifests. A symlink rename selects the complete generation atomically. The
previous compatible generation remains available for package rollback.

Queries derive from the active generation and immutable package metadata.
Writers serialize. Subsequent transactions collect abandoned incoming objects
and objects unreferenced by the current and previous generations. Preview may
prefetch authenticated content and update accepted trust state in RAM, while
leaving the active package generation unchanged.

Declared configuration backups live under `/run/rpk/etc`. Operator edits are
preserved during upgrades and differing defaults become `.pacnew`. Removal
creates `.pacsave` while preserving the mutable original for rollback.

Package services use restricted data declarations under
`usr/local/share/rpk/services/NAME.service`. Supported keys are `name`, `exec`,
repeated `argv`, `run_as`, `enabled`, repeated `after`, and `restart` with values
`never` or `on-failure`. Users must resolve to existing base accounts.
Executables must be in the active RPK projection. s6 supervises services after
base startup. Package services run through a fixed wrapper which validates
the active generation before executing the structured argument vector.
Service startup failure restores the prior generation where available.

## Package and repository authoring

`package.py` accepts a precompiled payload tree rooted at `usr/local`, a
PKGINFO file, an explicit Ed25519 signing-key path and a signer ID. It computes
installed bytes, file counts, canonical MTREE records and a detached signature.
Payload binaries are never executed by the builder.

Required PKGINFO keys use `key = value` lines:

```
pkgname = example
pkgver = 1.0
arch = mips
isa = mips32
endian = big
float_abi = hard-float-fpxx
libc = glibc-2.41
loader = glibc-2.41-ld.so.1
os_abi_min = 1
os_abi_max = 1
```

The builder supplies `installed_bytes` and `file_count`. Optional fields include
`pkgdesc`, repeated `depend`, `provides`, `conflict`, `group`, and `backup`.
Backup paths must be beneath `usr/local/etc`. Kernel-module metadata is
rejected for ephemeral packages. Firmware ABI identity comes from
`/etc/rpk/abi`. ELF validation checks MIPS O32 endianness, ISA, FPXX hard-float ABI,
interpreter and contained private-library RUNPATH. Arbitrary install hooks,
device nodes, set-ID files and unsafe links are rejected.

```
python3 sdk/xpkg/package.py --root <payload> --metadata <PKGINFO> \
  --output <package>.pkg.tar.zst --key <package-signing-key> --key-id package
python3 sdk/xpkg/repository-index.py --sequence <number> --expires <unix-time> \
  --key <repository-signing-key> --key-id repository \
  --output <repository-directory> <package>.pkg.tar.zst
```

The canonical `.MTREE` format starts with `RPK-MTREE-1` and contains lines
`SHA256 SIZE RELATIVE_PATH`. Symlink hashes cover the literal target bytes.
`trust.h` documents the exact signed authorization, snapshot and detached
signature encodings and domain separators. Root, repository and package roles
are distinct. Unknown and revoked signers, decreasing sequences and changed
material at an accepted sequence are rejected. Expiry is enforced once the
kernel reports synchronized time. On persistent systems, accepted trust,
repository and firmware sequences live in protected rootdata security storage.
RAM trials retain volatile sequence state and cannot install kernel firmware.

The build provisions trial signing keys once under the ignored SDK secrets
folder. Private keys stay on the build host. Firmware includes the public root,
signed delegated authorization and the signed demo. Keep the host signing keys
backed up securely if the same trial trust root should survive future builds.

## Bounds and validation

The current implementation bounds installed packages at 64, snapshot entries
at 128, archive entries at 2,048, individual metadata at 64 KiB and Zstd windows
at 1 MiB. Generation manifests are bounded at 64 KiB. Repository installation
currently downloads the complete snapshot's archives to resolve dependencies,
and therefore accepts at most 64 packages within the shared 24 MiB RAM cache
budget. Larger repositories fail before activation. Richer signed dependency
metadata can support lazy downloads in a later compatible format revision.

Expanded packages, metadata and transient downloads share the tmpfs ceiling.
Additional free-memory checks reserve 16 MiB headroom before large allocations
and extraction. Ed25519 verification has an archive-sized transient buffer,
with the archive capped at 24 MiB. The stripped target executable must remain
below 4 MiB. Normal target RSS and forwarding impact require physical-device
measurements.

`make -C sdk/rpk test` runs hostile archive, RAM mount, trust, metadata, ELF,
configuration, service, solver, HTTP and namespace CLI transaction tests.
The target build uses pinned libarchive, Zstd and a separate minimal OpenSSL
build retaining Ed25519 and SHA-256/SHA-512. Management crypto is built separately.
The normal BSP userspace build installs RPK and public trial provisioning.

Hardware gates remain for target RSS, private-library resolution through
projections, service lifecycle under load and reboot cleanup. Persistent module
indexes, UBI power-cut behavior and U-Boot recovery belong to NAND deployment.

## Local static repository transport

`static-server.py` serves an already published repository using Python's standard
library. It does not compile, sign or modify artifacts and does not introduce a
new metadata format. The flat signed snapshot and package filenames produced by
`repository-index.py` remain compatible with the current C client.

```
python3 sdk/xpkg/static-server.py --root <public-repository-directory> \
  --bind <listen-address> --port 8080
```

Use a dedicated public directory populated only with verified publication
artifacts. Keep signing keys, source trees, private configuration and staging
files outside that directory. The server cannot identify a private file copied
into its public root. Run it as an unprivileged user with read access only to the
published tree. Its default bind address is loopback; supply the host's LAN
address explicitly for router access. This is a local HTTP transport; production
Internet hosting should use a hardened static HTTPS server or CDN.

GET and HEAD support single byte ranges, including suffix ranges; invalid or
unsatisfiable ranges receive 416. Directory listings, dotfiles, traversal and
symlinks are rejected. Symlink-free descriptor-relative lookup prevents a
symlink replacement from escaping the public root. Published files should be
replaced atomically, never modified in place while being served.

Paths beneath `objects/`, `blobs/`, `releases/` and `snapshots/` receive a one-year
immutable cache policy and must never be overwritten. All other paths, including
mutable `latest` pointers and the current flat snapshot aliases, require cache
revalidation. This caching rule does not change the client's signed protocol.
Run `python3 sdk/xpkg/tests/static-server.py` for transport and isolation tests.


## Local precompiled catalog publication

The BSP `tools/build-rpk-catalog.sh` builds the initial jq, ethtool and iperf3
catalog selections from pinned upstream archives on the build host. Invoke
`fetch`, then each package name. Payloads and signed packages remain in the
ignored BSP build workspace. The binaries use the firmware's glibc and loader;
Oniguruma, libmnl and OpenSSL are linked into their respective tools.

`publish-local.py --public-root DIRECTORY --trust-dir FIRMWARE_ETC_RPK
--signing-key KEY --channel testing PACKAGES...` freezes artifacts privately,
validates them with the actual RPK client in an isolated RAM namespace, and
publishes content-addressed objects and a complete immutable release. Publication
is locked and snapshot sequences increase across channels. Previous releases
remain available. The regular `CHANNEL/latest` file is discovery information.
Configure the existing client with the printed immutable release path. It
verifies the existing RPK-SNAPSHOT-1 protocol without a metadata-format change.
This initial compatible publisher retains the client's documented catalog bounds.

Serve only that dedicated public directory with `static-server.py`. It provides
GET/HEAD/Range, bounded rotating logs, connection timeouts and a 16-request
concurrency bound. Signing keys and build sources stay outside the public root.

The build can read an optional repository URL from the ignored
`sdk/secrets/rpk/repository.url` and bake it into `/etc/rpk/repository.conf`.
The operator can override it for the current boot with `xpkg repo URL`. An
immutable release pin keeps one consistent snapshot available. To select a new
published release, update the provisioned URL or use the runtime command.

### Signed kernel firmware upgrades

`xpkg firmware download BASEURL` fetches `authorization`, `authorization.sig`,
`manifest`, `manifest.sig`, and `kernel.img` into a private directory in the
64 MiB, non-executable `/run/rpk-firmware` mount. The command prints the verified
staging directory. Release metadata uses the existing root-authorized firmware
signer policy and canonical `RPK-FIRMWARE-1` manifest; no release scripts run.
The firmware manifest must match the provisioned board, device, calibration,
libc, loader and OS ABI. A new kernel and module ABI may be declared by the
firmware signer.

Run `xpkg firmware install STAGEDDIR` to update the existing static `kernel`
UBI volume. Add `--reboot` to request the supervised clean reboot after verified
completion and lock release. Downloads, image verification, writing and readback
report progress. This command requires schema-2 persistent configuration and
refuses pending configuration recovery or active package/configuration changes.
The installer checks the current UBI/MTD identity and system partition geometry;
it does not assume fixed MTD or UBI numbers. It never formats, repartitions,
writes boot/environment partitions, or replaces rootdata. Existing configuration,
passwords, home directories, SSH/VPN keys and installed packages stay in rootdata.

The staged image stays on one open descriptor with a kernel read lease through
verification and installation. A concurrent writer is rejected or aborts the
installer. The installer validates the signed SHA-256, size and legacy uImage
header/data CRC before issuing `UBI_IOCVOLUP`, then streams bounded chunks,
synchronizes the volume and verifies its complete SHA-256 through the same
validated volume descriptor.

`xpkg firmware status` reports the durable transaction journal. Pending or failed
updates explicitly require recovery and are never reported as complete. A power
interruption during the single kernel-volume update can leave that volume
unbootable; the RAM recovery environment must explicitly reinstall the same
verified release or a newer one. The persistent rollback floor is advanced before
writing. An identical release may be retried; a lower sequence or a different
image reusing the accepted sequence is rejected. Staging RAM is volatile and a
release may need to be downloaded again after a reboot.

Host firmware tests use signed fixtures and mocked UBI/sysfs operations, including
write/readback failures, interruption, rollback and configuration/key preservation.
Those tests do not establish successful hardware installation or power-loss
recovery on a particular board.
