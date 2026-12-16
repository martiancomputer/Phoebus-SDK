#!/bin/sh
# Real forwarding/NAT regression in disposable user, mount and network namespaces.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p "$ROOT/out"
OUTPUT=$(mktemp -d "$ROOT/out/subnet-network.XXXXXX")
trap 'rm -r "$OUTPUT"' EXIT HUP INT TERM
export TEST_IP=$(command -v ip) TEST_WG=$(command -v wg)
export TEST_IPTABLES=$(command -v iptables) TEST_IP6TABLES=$(command -v ip6tables)
export TEST_SAVE=$(command -v iptables-save) TEST_SAVE6=$(command -v ip6tables-save)
export TEST_RESTORE=$(command -v iptables-restore) TEST_RESTORE6=$(command -v ip6tables-restore)
cc -std=c11 -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -D_TIME_BITS=64 -Os \
 -ffunction-sections -fdata-sections -Wall -Wextra -Werror \
 "$ROOT/tests/subnet-network.c" "$ROOT/common.c" "$ROOT/config-store.c" "$ROOT/platform.c" "$ROOT/settings.c" \
 "$ROOT/policy.c" "$ROOT/wireless.c" "$ROOT/vpn.c" "$ROOT/administration.c" \
 "$ROOT/terminal.c" "$ROOT/tailscale.c" "$ROOT/wifi.c" \
 -Wl,--gc-sections,--wrap=platform_run,--wrap=tailscale_peerapi_endpoint -lcrypto -o "$OUTPUT/subnet-network"
unshare -Urnm sh -s "$OUTPUT/subnet-network" <<'NAMESPACE'
set -eu
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
ip netns add peer
ip netns add client
ip netns add internet
ip link add tailscale0 type veth peer name eth0 netns peer
ip link add br0 type veth peer name eth0 netns client
ip link set tailscale0 address 02:00:00:00:01:01
ip netns exec peer ip link set eth0 address 02:00:00:00:01:02
ip link add wan-test type veth peer name eth0 netns internet
ip link set lo up
ip addr add 203.0.113.1/32 dev tailscale0
ip addr add 198.18.0.1/24 dev br0
ip addr add 192.0.2.2/24 dev wan-test
ip link set tailscale0 up
ip link set br0 up
ip link set wan-test up
ip route add default via 192.0.2.1 dev wan-test
ip route add 203.0.113.2/32 dev tailscale0 table 52
ip rule add pref 5210 fwmark 0x80000/0xff0000 lookup main
ip rule add pref 5230 fwmark 0x80000/0xff0000 lookup default
ip rule add pref 5250 fwmark 0x80000/0xff0000 unreachable
ip rule add pref 5270 lookup 52
ip netns exec peer ip link set lo up
ip netns exec peer ip addr add 203.0.113.2/32 dev eth0
ip netns exec peer ip link set eth0 up
ip netns exec peer ip route add 203.0.113.1/32 dev eth0
ip netns exec peer ip route add 198.18.0.0/24 via 203.0.113.1 dev eth0
ip netns exec peer ip route add default via 203.0.113.1 dev eth0
ip netns exec client ip link set lo up
ip netns exec client ip link set eth0 address 02:00:00:00:00:01
ip netns exec client ip addr add 198.18.0.100/24 dev eth0
ip netns exec client ip link set eth0 up
ip netns exec client ip route add default via 198.18.0.1
ip netns exec internet ip link set lo up
ip netns exec internet ip addr add 192.0.2.1/24 dev eth0
ip netns exec internet ip link set eth0 up
iptables -P FORWARD DROP
sysctl -qw net.ipv4.ip_forward=1
sysctl -qw net.ipv4.conf.all.rp_filter=0
sysctl -qw net.ipv4.conf.tailscale0.rp_filter=0
"$1"
ip netns exec peer ping -c 1 -W 2 198.18.0.100
# Reproduce the old unconditional LAN bypass on the same real packet path.
iptables -t mangle -D UI_MGMT_M -i br0 -m connmark --mark 0x01000000/0x01000000 -j MARK --set-xmark 0x00000000/0x00ffff00
iptables -t mangle -D UI_MGMT_M -i br0 -m connmark --mark 0x01000000/0x01000000 -j RETURN
if ip netns exec peer ping -c 1 -W 1 198.18.0.100 >/dev/null 2>&1; then
    echo 'FAIL old LAN bypass unexpectedly preserved the subnet reply' >&2
    exit 1
fi
printf '%s\n' 'PASS real subnet forwarding, reply connmark, NAT, per-device VPN isolation and old-mark regression'
# Advertise this router as an exit and verify actual WAN forwarding/NAT.
ip -6 addr add 2001:db8:1::1/128 dev tailscale0 nodad
ip -6 addr add 2001:db8:2::2/64 dev wan-test nodad
ip -6 route add 2001:db8:1::2/128 dev tailscale0 table 52
ip -6 rule add pref 5210 fwmark 0x80000/0xff0000 lookup main
ip -6 rule add pref 5270 lookup 52
ip netns exec peer ip -6 addr add 2001:db8:1::2/128 dev eth0 nodad
ip netns exec peer ip -6 route add 2001:db8:1::1/128 dev eth0
# The production TUN is point-to-point and has no neighbor discovery.
# Static link neighbors give the veth fixture the same IP behavior.
ip -6 neigh add 2001:db8:1::2 lladdr 02:00:00:00:01:02 dev tailscale0 nud permanent
ip netns exec peer ip -6 neigh add 2001:db8:1::1 lladdr 02:00:00:00:01:01 dev eth0 nud permanent
ip netns exec peer ip -6 route add 2001:db8:2::/64 via 2001:db8:1::1 dev eth0
ip netns exec internet ip -6 addr add 2001:db8:2::1/64 dev eth0 nodad
sysctl -qw net.ipv6.conf.all.forwarding=1
TEST_ADVERTISE_EXIT=1 TEST_IPV6_NAT=1 "$1"
ip netns exec peer ping -c 1 -W 2 192.0.2.1
ip netns exec peer ping -6 -c 1 -W 2 2001:db8:2::1
ip6tables-save -c -t nat | grep 'UI_MGMT_S.*MASQUERADE'
# Disabling exit service must revoke both families while retaining Home routing.
TEST_IPV6_NAT=1 "$1"
if ip netns exec peer ping -c 1 -W 1 192.0.2.1 >/dev/null 2>&1; then exit 1; fi
if ip netns exec peer ping -6 -c 1 -W 1 2001:db8:2::1 >/dev/null 2>&1; then exit 1; fi
ip netns exec peer ping -c 1 -W 2 198.18.0.100
printf '%s\n' 'PASS real IPv4/IPv6 exit forwarding, NAT and disable/revocation'

# Model the ordinary Home-to-WAN forwarding rules outside the policy chain.
ip netns exec client ip addr add 198.18.0.172/32 dev eth0
ip netns exec internet ip route add 198.18.0.0/24 via 192.0.2.2
iptables -A FORWARD -i br0 -o wan-test -j ACCEPT
iptables -A FORWARD -i wan-test -o br0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
if ip netns exec client ping -I 198.18.0.172 -c1 -W1 192.0.2.1 >/dev/null 2>&1; then
    echo 'FAIL secondary IP bypassed a fail-closed VPN' >&2
    exit 1
fi
TEST_RESERVATION=1 "$1"
ip netns exec client ping -I 198.18.0.100 -c1 -W2 192.0.2.1
ip netns exec client ping -I 198.18.0.172 -c1 -W2 192.0.2.1
# A direct DNS query should traverse WAN from either address. Use a
# private responder which returns a matching NOERROR response to each query.
ip netns exec internet python3 - <<'PYTHON' &
import socket
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    sock.bind(('192.0.2.1',53))
    sock.settimeout(5)
    for i in range(2):
        data,peer=sock.recvfrom(512)
        sock.sendto(data[:2]+bytes.fromhex('8180')+data[4:],peer)
PYTHON
server=$!
ip netns exec client python3 - <<'PYTHON'
import socket,time
time.sleep(0.15)
for host in (100,172):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.bind((f'198.18.0.{host}',0))
        sock.connect(('192.0.2.1',53))
        query=bytes.fromhex('01230100000100000000000004746573740000010001')
        sock.send(query)
        assert sock.recv(512)==query[:2]+bytes.fromhex('8180')+query[4:]
PYTHON
wait "$server"
echo 'PASS reservation-only Home alias forwarding, UDP DNS and VPN isolation'
# Protect the site even when WAN is up but the XFRM interface is missing.
ip netns exec internet ip addr add 198.18.1.1/32 dev lo
ip netns exec client ping -c1 -W2 198.18.1.1
TEST_IPSEC=1 TEST_RESERVATION=1 "$1"
iptables -C UI_MGMT_I -i wan-test -s 192.0.2.1 -p udp --dport 500 -j ACCEPT
iptables -C UI_MGMT_I -i wan-test -s 192.0.2.1 -p udp --dport 4500 -j ACCEPT
if ip netns exec client ping -c1 -W1 198.18.1.1 >/dev/null; then
    echo 'FAIL protected subnet leaked onto WAN' >&2
    exit 1
fi
ip netns exec client ping -c1 -W2 192.0.2.1
echo 'PASS IPsec peer ingress and fail-closed site routing with ordinary WAN alive'
NAMESPACE
