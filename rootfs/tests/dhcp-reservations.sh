#!/bin/sh
# Synthetic DISCOVER / REQUEST exchanges against a cross-compiled BusyBox.
# QEMU_MIPS may name a wrapper for a locally provisioned emulator.
set -eu
test -x "${1:?Provide the MIPS BusyBox executable}"
exec unshare -Urnm sh -s -- "$1" <<'NETNS'
set -eu
mount -t tmpfs tmpfs /run
ip link add lan type veth peer name host
ip link set lan up
ip addr add 198.18.0.1/24 dev lan
ip netns add client
ip link set host netns client
ip -n client link set host up
ip -n client link set lo up
ip -n client addr add 198.18.0.3/24 dev host
cat > /run/scope <<EOF
max_leases 6
start 198.18.0.100
end 198.18.0.105
interface lan
lease_file /run/leases
pidfile /run/dhcp.pid
option subnet 255.255.255.0
option router 198.18.0.1
option dns 198.18.0.1
static_lease 02:00:00:00:00:01 198.18.0.172
static_lease 02:00:00:00:00:02 198.18.0.100
EOF
"${QEMU_MIPS:-qemu-mips}" "$1" udhcpd -f -a 10 /run/scope &
pid=$!
trap 'kill $pid 2>/dev/null || true' EXIT
sleep .25
kill -0 "$pid"
ip netns exec client python3 - <<'PY'
import socket as s,struct
c=s.socket(s.AF_INET,s.SOCK_DGRAM)
c.settimeout(3)
c.setsockopt(s.SOL_SOCKET,s.SO_BROADCAST,1)
c.setsockopt(s.SOL_SOCKET,s.SO_BINDTODEVICE,b'host\0')
c.bind(('',68))
def exchange(i,msg,ip):
 xid=0x1000+i
 b=struct.pack('!BBBBIHH16x6s202xI',1,1,6,0,xid,0,0x8000,bytes([2,0,0,0,0,i]),0x63825363)
 opts=bytes([53,1,msg,50,4])+s.inet_aton(ip)
 if msg==3: opts+=bytes([54,4])+s.inet_aton('198.18.0.1')
 c.sendto((b+opts+b'\xff').ljust(300,b'\0'),('198.18.0.255',67))
 r=c.recv(1500)
 assert r[4:8]==b[4:8] and r[240:243]==bytes([53,1,{1:2,3:5}[msg]]),r[240:250]
 return s.inet_ntoa(r[16:20])
for i,ip in [(3,'198.18.0.100'),(1,'198.18.0.100'),(2,'198.18.0.100')]:
 offer=exchange(i,1,ip)
 print('client',i,'requested',ip,'offered',offer,flush=True)
 if i==3: assert offer!='198.18.0.100'
 else: assert offer==('198.18.0.172' if i==1 else '198.18.0.100')
 assert exchange(i,3,offer)==offer
print('PASS MIPS udhcpd DISCOVER to ACK')
PY
NETNS
