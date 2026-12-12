# Guarded 5 GHz automatic channel selection

`/etc/s6/scripts/wifi-acs` uses the installed upstream `iw` nl80211 interface.
The vendor `iwlist` previously packaged by the BSP did not implement scanning;
substituting an upstream WEXT client also would not prove a fresh driver scan.
The ACS path therefore requests a bounded passive scan and respects any driver
busy/unsupported/abort result. It never changes interface mode, downs an AP,
uses `ap-force`, restarts hostapd, or enables DFS/CAC.

ACS requires both `ACS_ENABLE=1` and an enabled, explicitly automatic 5 GHz
radio policy in `/run/router-mgmt/mgmtd/wireless/radio-r5.json`. Manual channel
selection, missing state, malformed JSON or unknown width skips the cycle.
The native radio adapter retains a concrete legal startup channel in hostapd
while recording automatic intent separately. Width is the requested 20, 40 or
80 MHz, never an unconditional 80 MHz.

`/etc/wifi-acs.conf` is parsed as bounded scalar data, never sourced as shell.
Unknown/duplicate keys, shell expressions and out-of-range settings are rejected.
Legacy candidate triples constrain control channels; centres are derived from
width and current capabilities. An empty candidate list permits all eligible
runtime candidates. The normal interval is 1800 seconds.

The shared `/usr/libexec/wifi-acs.awk` parser reads actual `iw phy` channel and
width capabilities. It rejects disabled/no-IR/radar channels, requires every
occupied subchannel and relevant HT/VHT/HE support, and independently excludes
5 GHz DFS channels even if a self-managed driver omits radar flags. Its
conservative non-DFS scope is channels 36–48 and 149–177. The management adapter
also uses its channel rows, including the separate 2.4 GHz 20/40 MHz mode.

All currently up interfaces on the same wiphy participate in station and
byte-counter checks. With the sleep guard enabled, any associated station
blocks scanning because standard station output cannot establish its power-save
state. Missing counters, unsupported station queries and resets also block the
cycle. Disabling that guard explicitly retains the aggregate traffic guard.
Active interface identity is checked again after the scan to catch a new or
restarted BSS.

A shared radio transaction flock covers sampling, scanning and CSA. Contention
skips a cycle; it does not block a web apply indefinitely. Intent, operating
channel, stations, traffic and current regulatory permission are rechecked
before `hostapd_cli chan_switch`. A command failure or `FAIL` response cannot
be reported as an accepted CSA. Even a successful CSA does not edit hostapd
configuration or any other `/etc` file. Private temporary files live in a
mode-0700 random `/run` directory and are removed at shutdown.

The daemon's interval wait is interruptible. Each cycle runs in a private
process group; TERM/INT/HUP stops the cycle and its command descendants before
the waiting parent exits. BusyBox command timeouts are finite and escalate to
KILL after a one-second grace period. There is no scan-result cache assumed to
be current, persistent scan log, or busy loop.

`python3 sdk/tests/wifi-acs.py` tests the production shell and parser with inert
nl80211/hostapd/sysfs fixtures. It covers manual selection, requested widths,
regulatory and hardware restrictions, unsupported/empty/partial scan output,
all-BSS busy and unknown states, counter errors, policy changes, CSA errors,
configuration preservation, lock contention, BSS creation, and real process-tree
shutdown during an interval and a blocked scan. Hardware acceptance still
requires an idle automatic-policy scan and CSA on the actual radio; a successful
on-channel scan establishes the backend operation, not every ACS release gate.
