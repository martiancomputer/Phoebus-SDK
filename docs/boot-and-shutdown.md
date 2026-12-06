# Boot ordering, Fastmap and clean reboot

The board image retains persistence, authentication, network policy, both radios,
VPN support, package services, diagnostics and the configured kernel features.
Optimization removes blocking diagnostic waits, redundant process launches and
unnecessary copying; it does not bypass configuration validation or integrity
checks.

## UBI boot argument compatibility

The target kernel's UBI parser has an `enable_fm` field in the fifth position of
`ubi.mtd`. Its omitted value is zero. A bare `ubi.mtd=system` therefore requests
per-device Fastmap disable even when `ubi.fm_autoconvert=1` is present. UBI then
forces a full scan and discards an existing map. The global module parameter
alone is not sufficient evidence that Fastmap is active.

The BSP early command-line compatibility helper expands legacy bare `ubi.mtd`
arguments to the equivalent of `ubi.mtd=system,0,0,-1,1` only when global
Fastmap autoconversion is explicitly enabled. Explicit per-device fields,
including a zero enable flag, remain unchanged. Bounds failures retain the
supplied command line. No upstream UBI parser or on-flash format is replaced.
This lets an installed Fastmap-capable bootloader continue working without a
bootloader rewrite. The actual target UBI parser is exercised by the host test.

A device with no valid map still needs an initial full scan. The corrected
kernel can then create and retain a map. Subsequent U-Boot and Linux attaches
must be measured; CRC validation and full-scan fallback remain enabled.

## Startup phases

Persistent storage and configuration validation precede service activation.
The service syntax validator uses shell built-in reads instead of creating a
`head` process for every metadata file. s6-rc still validates and compiles the
service graph in RAM.

Default upgrades reuse unchanged private baseline files, never administrator
files, and synchronize the complete staged baseline before publishing its
new generation. Active configuration replacements retain their individual
durability checks. First provisioning records its generation once rather than
immediately performing another full merge.

After zone and wireless restoration, local AP/DHCP/DNS services are released
through s6 in parallel with VPN and forwarding-policy restoration. WAN forwarding
remains blocked and hardware offload remains quiesced until all policy has been
restored. Process launch and AP/DHCP/Internet readiness are distinct events.

The September/October service graph made WAN depend on `network`, rather than
on the LAN-port opening service. This relationship is restored: the selected
WAN runs on SDS-0 through its own switch, so opening all LAN aliases is not a
WAN prerequisite. Shared driver/MAC initialization, confirmed uplink replay
and the early firewall guard still precede WAN activation. Its supervised
client opens only its selected interface; the Ethernet oneshot opens LAN ports
alongside it. DHCP, PPP and IPv6 retain their configured modes.

Boot firewall construction uses bounded restore transactions rather than one
process per rule. The initial IPv4 filter is closed until the SSH ingress
policy is installed; only then are the normal LAN and stateful forwarding
rules appended. IPv4/IPv6 early WAN guards preserve DHCP/ICMPv6 exceptions and
default-deny forwarding. The existing transaction lock covers these changes.

Tailscale initialization overlaps zone/radio restoration. Warm startup requires
the replay and restored-uplink markers, quiesced offload and disabled IPv4/IPv6
forwarding. The patched WAN monitor keeps control/transport offline until the
final config-restored event. Confirmed preferences are still applied before
that event; a warm daemon is not an Internet-readiness indication.

Independent shell syntax checks run in batches of at most four. Every child
is reaped and any failed check rejects activation; scripts are never executed
by validation. Service databases and supervision remain in RAM. Monotonic
phase logs distinguish WireGuard restore, Tailscale restore and final policy
reconciliation so future delays can be attributed rather than inferred.

`startup:` kernel-ring markers report monotonic phase timestamps. They contain
phase names, not credentials, addresses or SSIDs. Saved-adapter logs also report
phase duration. The existing remote kernel collector can capture these records.
Diagnostics remain available on demand; switch initialization no longer waits
three seconds just to print a settled PHY/counter dump.

## Supported clean shutdown

Run `reboot`, `halt` or `poweroff` without arguments as root. These commands
submit a fixed action to a normally-down s6 service. It runs independently of
the requesting SSH or HTTP session.

The worker rejects an active package transaction, stops management before its
dependencies, waits with finite deadlines, stops other supervised services,
closes remaining sessions holding persistent files, synchronizes data, and
unmounts rootdata bind mounts from deepest to shallowest. Only after rootdata is
unmounted does it detach the identity-checked UBI device. The detach path writes
a Fastmap checkpoint using the existing kernel UBI implementation. Any busy
mount, failed detach or service timeout stops shutdown rather than forcing it.
Console recovery remains available. Boot and environment partitions are not
modified by this process.

Explicit BusyBox options retain their existing behavior. In particular,
`reboot -f` and `busybox reboot -f` are recovery/forced-reset paths and skip the
clean lifecycle. Physical power loss also skips it. UBIFS recovery or a
correctness-preserving full UBI scan after an unclean reset is not evidence that
a clean shutdown succeeded.

The source tests cover failure ordering and nonzero UBI IDs without touching
real devices. Release verification still requires target cold/warm boot timing,
normal shutdown cycles, configuration integrity, AP association, DHCP, WAN,
VPN policy enforcement and Fastmap attachment in both bootloader and kernel.

Offline boot does not require a Tailscale PeerAPI listener. Confirmed exit-node
forwarding policy is compiled with no endpoint-specific ingress allowance until
LocalAPI reports a validated listener. LocalAPI transport/parser errors still
fail policy replay; an absent listener is a normal offline state.

The existing management supervisor reacts to netlink link/address changes and
the `config-restored` marker. Each event burst arms at most 15 local endpoint
checks over 30 seconds, spaced two seconds apart. Events during an active window
coalesce rather than extending its deadline. There is no idle endpoint poller or
additional service/process. A later event can arm a fresh bounded window.

Reconciliation waits for confirmed startup and skips pending Wi-Fi/settings
transactions or recovery. It uses the existing firewall writer lock and caches
an endpoint tuple only after policy succeeds. A missing previously available
listener revokes its old allowance; malformed LocalAPI data does not replace
working rules. Once a new listener is available, its exact ingress allowance is
reconciled without changing saved Tailscale preferences. Target WAN-loss/return
and exit-node DNS acceptance remain separate from the source fixtures.

Early LAN SSH and confirmed boot policy serialize on the same firewall
transaction lock. Boot policy acquisition retries contention for at most
20 seconds, then reports a timeout and retains the forwarding guard. Other
lock errors fail immediately. API and deferred-endpoint reconciliation retain
nonblocking acquisition, so this startup allowance cannot stall the resident
management event loop. SSH starts early for recovery without bypassing policy
replay or making a lock failure successful.

## Administrator-editable SSH and LED settings

The ordinary SSH account is unprivileged. Use `su -` before reading or changing
root-owned daemon configuration. No rebuild is required for these settings.

| Configuration | Authoritative persistent location | Apply changes |
| --- | --- | --- |
| `/ssh/server.conf` | `/data/ssh/server.conf` | `ssh-reload` |
| `/etc/dropbear/server.conf` | Same bind-mounted directory as `/ssh` | `ssh-reload` |
| `/etc/phoebus/gpio.conf` | `/data/config-v2/etc/phoebus/gpio.conf` | `gpioctl reload` |

The SSH daemon is Dropbear, so it does not consume OpenSSH's `sshd_config`.
The structured configuration currently exposes these keys:

```ini
port=20001
password_auth=yes
root_login=key-only
lan_interface=br0
```

`password_auth` accepts `yes` or `no`. `root_login` accepts `no`, `key-only`,
or `yes`. The validated listening port also drives both firewall families.
`ssh-reload` validates the candidate before restarting the supervised listener
and restores the previous validated policy if startup fails. A listener restart
can disconnect an existing SSH session. Password disabling requires the
existing verified-key provisioning proof; valid host keys are retained.

GPIO configuration controls brightness, event effects and blink timing for
power, LAN, Internet, both Wi-Fi radios and VPN. Global brightness is 0–255.
Wiring and producer permissions remain compiled into the daemon. The root-owned
configuration must be a regular file with mode 0600 or 0640. `gpioctl reload`
validates the entire file before replacing active policy; invalid configuration
leaves the prior policy running. `gpioctl status` is available without root.
