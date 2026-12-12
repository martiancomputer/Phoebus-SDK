# Access controls and local validation

## Traffic path

A dedicated management listener binds the address and device of the kernel
Tailscale interface. LAN uses the existing listener. The source comes from
the accepted socket. HTTP forwarding headers confer no trust. Each observed
address has its own budget. A proxy or source NAT can collapse several users
onto one address. Userspace Tailscale and reverse proxies need separate
validation before they can be treated as trusted ingress paths.

The kernel management chains use the existing xtables backend, with a
source set checked in mangle INPUT before the established filter rules.
New Tailscale management SYNs share 24 per second with a burst of 32 per
address family, across the management ports. SSH policy refreshes these
chains separately from the Go service. The listener enforces its own limits
even if that service fails. When network policy denies access, transport
filtering can drop traffic before any HTTP response. Requests reaching the
denied web listener get a static HTTP 403 while response budgets allow.

## Initial application budgets

These are settings and limits for testing. Target acceptance is pending.

| Per one-second window unless stated | LAN peer / aggregate | Tailscale peer / aggregate |
| --- | --- | --- |
| Connections | 96 / 160 | 12 / 24 |
| Requests | 72 / 120 | 9 / 18 |
| Error responses | 24 / 40 | 4 / 12 |
| Error bytes including a header allowance | 32 / 48 KiB | 4 / 16 KiB |
| Open connections | 12 / 16 | 4 / 6 |
| Concurrent TLS handshakes, aggregate | 8 | 3 |
| Source slots | 64 | 64 |

The combined connection pool has 16 slots. The remote ceiling leaves ten
for local access. HTTP/1.1 closes after one request, except for bounded SSE
streams. HTTP/2 and pipelining are unavailable. The initial handshake/read
deadline is five seconds. Header, login and general body ceilings are 8, 4
and 64 KiB respectively. Sixteen peer budget violations trigger a 30-second
local block. The Go detector tracks at most 256 sources and queues 64 events.
Its defaults are six credential failures within 60 seconds and a 120-second
ban, with escalation. Trusted addresses still face connection limits.
The 6 MiB Go memory target is soft. Measure actual PSS.

Quarantine persists separately from temporary bans. Use an unaffected local
administrator session to release a source. For a compromised machine, also
revoke access in the trusted tailnet administration console. Retain physical
console recovery. Filtering after decapsulation cannot recover bandwidth or
tunnel CPU already spent. Protect a saturated upstream link at an independent
point ahead of the bottleneck.

## Evidence and remaining tests

The host suite checks admission, replacement and revocation of session
cookies, login queue bounds, deadlines, expiry, SSH key metadata, separate
root grants, idle versus absolute timeouts, escalation and persistence
rollback. The deterministic admission test uses synthetic counters and no
network traffic. The local browser test uses synthetic router data.

Before deployment, measure IPv4 and IPv6 on the actual tunnel and LAN, also
with the guard stopped. Record offered, admitted and refused connections,
handshake peaks, HTTP work, denial bytes, log volume, local SSH and web
responsiveness, DNS latency, forwarding throughput, softirq and tunnel CPU,
PSS, and recovery after overload. Verify no restarts or OOM. Exercise SSH
batches, session termination, quarantine and explicit release. Repeat SQM
tests after WAN reconnect and reboot. Measure both radios near, midway and
at the edge of coverage under single and mixed workloads before attributing
any range or throughput change to the new controls.
