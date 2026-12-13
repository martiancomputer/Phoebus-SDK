#!/bin/sh
# Disposable network namespaces only. No host uplinks or persistent keys.
set -eu
if [ "${1:-}" != "--isolated" ]; then
 exec unshare -Urnm sh "$0" --isolated
fi
# Require the single-ID mapping created by unshare and a fresh network stack.
test "$(id -u)" = 0
test "$(awk 'NR==1 {print $3}' /proc/self/uid_map)" = 1
test "$(ip -o link | wc -l)" = 1
umask 077
mount --make-rprivate /
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
cd /tmp
ip link set lo up
echo 1 > /proc/sys/net/ipv4/ip_forward
# Match the router policy-routing environment inside this namespace.
echo 0 > /proc/sys/net/ipv4/conf/all/rp_filter
echo 0 > /proc/sys/net/ipv4/conf/default/rp_filter
for i in 0 1; do
 ns="lab$i"; wgdev="wg-ui$i"; peer="test$i"; lan="br$i"
 ip netns add "$ns"
 ip netns add host$i
 ip link add "$lan" type veth peer name h$i
 ip link set h$i netns host$i
 ip addr add 198.18.$i.1/24 dev "$lan"
 ip link set "$lan" up
 ip -n host$i link set lo up
 ip -n host$i addr add 198.18.$i.2/24 dev h$i
 ip -n host$i link set h$i up
 ip -n host$i route add default via 198.18.$i.1
 ip link add "$wgdev" type wireguard
 ip link add "$peer" type wireguard
 wg genkey > client
 wg genkey > server
 wg set "$peer" private-key server listen-port $((51000+i)) peer "$(wg pubkey <client)" allowed-ips 192.0.2.2/32
 wg set "$wgdev" private-key client fwmark 524288 peer "$(wg pubkey <server)" allowed-ips 0.0.0.0/0 endpoint 127.0.0.1:$((51000+i))
 ip link set "$peer" netns "$ns"
 ip -n "$ns" link set lo up
 ip -n "$ns" addr add 203.0.113.198/32 dev "$peer"
 ip -n "$ns" link set "$peer" up
 ip -n "$ns" route add 192.0.2.2/32 dev "$peer"
 ip address add 192.0.2.2/32 dev "$wgdev" noprefixroute
 ip link set "$wgdev" mtu 1420 up
 mark=$((28672+i*256))
 ip rule add priority $((5000+i)) fwmark "$mark"/0xff00 lookup $((200+i))
 ip route add default dev "$wgdev" table $((200+i)) metric 10
 ip route add blackhole default table $((200+i)) metric 32760
 iptables -t mangle -A PREROUTING -i "$lan" -s 198.18.$i.2 -j MARK --set-xmark "$mark"/0xff00
 iptables -t nat -A POSTROUTING -s 198.18.$i.2 -o "$wgdev" -j MASQUERADE
 ip netns exec "$ns" python3 -u -c 'import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(("203.0.113.198",9041));s.settimeout(15);open("up"+sys.argv[1],"w").close()
try:
 while True:
  data,p=s.recvfrom(100); assert p[0]=="192.0.2.2";s.sendto(sys.argv[1].encode()+data,p)
except TimeoutError: pass' "$i" &
 if [ "$i" = 0 ]; then server0=$!; else server1=$!; fi
done
rm -f client server
for n in $(seq 1 100);do
 if [ -e up0 ] && [ -e up1 ]; then break; fi
 sleep .05
done
test -e up0 && test -e up1 || exit 1
cat > check.py <<'PY'
import socket,sys,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3);s.bind(('',10000));s.connect(('203.0.113.198',9041))
for i in range(24):
 data=str(i).encode()
 s.send(data);assert s.recv(100)==sys.argv[1].encode()+data;time.sleep(.025)
print('Peer',sys.argv[1], 'returned 24 encrypted replies')
PY
ip netns exec host0 python3 check.py 0 & a=$!
ip netns exec host1 python3 check.py 1 & b=$!
wait "$a";wait "$b"
ip link del wg-ui0
ip netns exec host1 python3 check.py 1
kill "$server0" "$server1" || :
echo 'PASS same tunnel address, same destination and UDP port, independent NAT and teardown'
