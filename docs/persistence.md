# Persistent administration and SSH (schema 2)

NAND boots mount the existing `rootdata` UBIFS volume before compiling or
starting services. Failure to mount or validate it enters a labelled console
recovery shell. Boot does not silently substitute disposable defaults.

`/data/config-v2/etc` is the authoritative `/etc` configuration tree, including
networking, firewall, wireless, DHCP/DNS, hostname, account files, GPIO and all
three s6 configuration directories. `/home` and `/root` have separate persistent
trees. No firmware binaries under `/bin`, `/sbin`, `/usr` or `/lib` are overlaid.
TLS identity is directly backed by `/data/tls`, independent of web confirmations.
Management credentials, Tailscale state and XPKG stores retain their existing
UBIFS locations. `/ssh` and `/etc/dropbear` are bind mounts of `/data/ssh`.

Runtime supervision, sockets, PID files, transaction workers, counters, caches
and logs remain in RAM. Generated s6 databases live under `/run/s6-rc`.
`resolv.conf` and learned WAN DNS point into `/run/resolver`; administrator
`resolv.manual` remains persistent. Unchanged boots do not rewrite defaults.

## Editing and durability

Normal editors, `passwd`, authorized-key provisioning, CLI changes and web
configuration now edit persistent files. Use an atomic replacement followed by
file and parent-directory fsync when power-loss durability is required. The
`persistent-tree sync PATH` helper exposes fsync for administrative scripts.
Configuration trees use UBIFS SYNC/DIRSYNC inode flags, inherited by newly
created files and directories, so ordinary CLI/editor writes are synchronous.
The boot helper checks flags before changing them, avoiding repeated NAND
writes. Atomic replace plus fsync remains required for multi-file consistency;
`sync` is appropriate before cutting power during unusual manual operations.
Web transactions use fsynced files and a durable pre-apply snapshot/marker.
Unconfirmed changes recover after power loss; ordinary CLI edits are not
replaced by an older web snapshot during boot.

## SSH

Edit `/ssh/server.conf`, owned by root, mode 0600. The complete schema is:

```
port=20001
password_auth=yes
root_login=key-only
lan_interface=br0
```

`root_login` accepts `no`, `key-only`, or `yes`. Port range is 1–65535;
2230–2233 remain reserved for management SSH leases. Unknown keys, duplicates,
unsafe permissions, invalid interfaces and shell expressions are rejected.
The file is parsed as data. `ssh-reload` validates it, restarts the supervised
listener, checks startup and recovers the previous working configuration on
failure. Both firewall families and Dropbear use one validated RAM snapshot.
Ingress is limited to connected prefixes on the configured LAN interface;
WAN and other sources are denied. Lease guardians retain their separate ports,
expiry, cgroups and authentication restrictions.

Host keys are created only if absent during initial provisioning, with durable
publication. Existing corrupt keys cause recovery rather than silent replacement.
ECDSA keys from older images are retained; Ed25519 host and user keys are
supported. Dropbear 2026.94's hybrid ML-KEM exchange is preserved.

Authorized keys belong in the supported user's persistent `.ssh/authorized_keys`.
Directories must be user-owned mode 0700, files mode 0600. First verify an actual
public-key login from a separate client session. An administrator may then record
`sha256sum <admin-home>/.ssh/authorized_keys > /ssh/key-access.sha256`, fsync the
file and directory, and select `password_auth=no`. The startup guard verifies
that exact key-file digest before permitting passwordless operation. Merely
creating a nonempty authorized_keys file is insufficient. Keep console recovery
available while changing authentication.

## Service modifications and upgrades

Edit `/etc/s6/source`, `/etc/s6/scripts` and `/etc/s6/sv`, then run
`service-reload`. Shell syntax and service dependencies are checked before
activating the generated RAM database. Restart affected longruns explicitly to
apply changed arguments. Boot falls back to immutable firmware s6 defaults if
persistent service syntax or database compilation fails; a RAM recovery marker
identifies this state. `persistent-config-recover --factory-services` retains the
administrator service tree as `s6.saved` and restores firmware service defaults.

Schema 2 performs a three-way defaults merge: old firmware defaults, new defaults
and administrator files. Unmodified files receive fixes, new defaults are added,
intentional deletions stay deleted and conflicting edits are reported before
activation. Changed obsolete overrides are not silently executed. Conflicts leave
configuration intact and require console review; immutable defaults remain
available under `/usr/share/factory`. Unknown schema versions fail closed.
Never delete rootdata during a routine firmware upgrade.

`storage-writes` is a read-only diagnostic snapshot. Its process write-byte counts
include RAM traffic and do not prove physical NAND writes. `storage-writes --trace 10` captures a bounded MTD/UBI/UBIFS trace in RAM
when physical attribution is needed. The ring is limited to 64 KiB per CPU;
background UBI workers may perform the physical write after an originating
process dirties a file, so correlate events rather than assuming one PID owns all writes. No background trace or
persistent telemetry log is enabled by default.
