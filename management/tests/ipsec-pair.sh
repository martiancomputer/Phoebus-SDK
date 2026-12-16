#!/bin/bash
set -euo pipefail
umask 077
# Test native strongSwan from an explicitly supplied local build.
# Both endpoints run inside private network, mount and user namespaces.
cd "$(dirname "$(realpath "$0")")/../.."
src=$(realpath "${SWAN_SOURCE:?provide the built native source directory}")/src
if [[ $# == 0 ]]; then
    mkdir -p management/out
    C=$(mktemp -d "$PWD/management/out/ike.XXXXXXXX")
    export C
    trap 'rm -r "$C"' EXIT
    cc -std=c11 -D_GNU_SOURCE -Os -ffunction-sections -fdata-sections -Wl,--gc-sections \
        management/tests/ipsec-render.c management/common.c -lcrypto -o "$C/render"
    for method in psk pubkey; do
        timeout 30 unshare -Urnm bash management/tests/ipsec-pair.sh "$method"
    done
    exit
fi
test "$(id -u)" = 0
test "$(awk '{print $3}' /proc/self/uid_map)" = 1
test -x "$C/render"
export LD_LIBRARY_PATH=$src/libstrongswan/.libs:$src/libcharon/.libs:$src/libcharon/plugins/vici/.libs
export SWAN=$src/swanctl/.libs/swanctl CHARON=$src/charon/.libs/charon
mode=$1
if [ "$mode" = endpoint ];then
  mount -t tmpfs tmpfs /run
  trap 'kill "$pid" 2>/dev/null || :;wait "$pid" 2>/dev/null || :' EXIT
  mkdir -p /run/ipsec/conf/{x509,x509ca,private}
  export STRONGSWAN_CONF=/run/ipsec/strongswan.conf
  sed "s|/usr/sbin/swanctl|$SWAN|" rootfs/etc/strongswan.conf > "$STRONGSWAN_CONF"
  "$C/render" "$2" "$3" </tmp/key >/run/ipsec/conf/swanctl.conf
  if [ "$3" = pubkey ];then
    cp /tmp/ca.pem /run/ipsec/conf/x509ca/
    cp /tmp/site"$2".pem /run/ipsec/conf/x509/local.pem
    cp /tmp/site"$2".key /run/ipsec/conf/private/key.pem
  fi
  ip link set lo up
  ip addr add "198.18.$2.1/24" dev lo
  ip addr add "192.0.2.$2/24" dev link"$2"
  ip link set link"$2" up
  sed 's@^ip=/usr/sbin/ip-full@ip=ip@' rootfs/usr/libexec/ipsec-link >/run/link
  sh /run/link up "198.18.$((3-$2)).0/24"
  iptables -A OUTPUT -o link"$2" -d "198.18.$((3-$2)).0/24" -j DROP
  "$CHARON" --debug-dmn 1 --debug-cfg 1 --debug-net 1 >"$C/$3-$2.log" 2>&1 &pid=$!
  if [ "$2" = 2 ];then
    read -r -t 18 _ <>"$C/done" || :
  else
    sleep 2
    "$SWAN" --list-sas
    ping -I 198.18.1.1 -c 3 -W 2 198.18.2.1
    "$SWAN" --list-sas |grep 'INSTALLED'
    ip -s xfrm state list nokeys | awk '/packets\)/ && $2+0>=3 {n++} END {exit n!=2}'
    sh /run/link down
  fi
  exit
fi
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
openssl rand -hex 32 >/tmp/key
if [ "$mode" = pubkey ];then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -days 1 -subj /CN=TestCA -keyout /tmp/ca.key -out /tmp/ca.pem 2>/dev/null
  for n in 1 2;do
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -subj /CN=site$n.example -addext subjectAltName=DNS:site$n.example -keyout /tmp/site$n.key -out /tmp/site$n.req 2>/dev/null
    openssl x509 -req -in /tmp/site$n.req -CA /tmp/ca.pem -CAkey /tmp/ca.key -CAcreateserial -copy_extensions copy -days 1 -out /tmp/site$n.pem
  done
fi
ip netns add peer
ip link add link1 type veth peer name link2 netns peer
test -p "$C/done" || mkfifo "$C/done"
ip netns exec peer unshare -m bash management/tests/ipsec-pair.sh endpoint 2 "$mode" & peer=$!
trap 'kill "$peer" 2>/dev/null || :' EXIT
sleep 1
unshare -m bash management/tests/ipsec-pair.sh endpoint 1 "$mode"
echo done >"$C/done"
wait "$peer"
