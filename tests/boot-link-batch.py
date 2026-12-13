#!/usr/bin/env python3
"""Run the boot link scripts against disposable links without touching host networking."""
from pathlib import Path
import os
import subprocess
import tempfile

scripts = Path(__file__).resolve().parents[1]/'rootfs/etc/s6/scripts'
network = (scripts/'network-up').read_text()
ethernet = (scripts/'ethernet-up').read_text()
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    # Use test-only link names and synthetic addresses inside a fresh network namespace.
    # Replace the module, sysctl and persistent configuration paths with inert fixtures.
    network = network[network.index('/usr/libexec/boot-mark accelerator-ready'):]
    network = network.replace('/usr/libexec/boot-mark', ':')
    network = network.replace('/sys/class/net/',tmp+'/net/')
    ethernet = ethernet.replace('/sys/class/net/',tmp+'/net/')
    for name, body in [('network',network),('ethernet',ethernet)]:
        body = body.replace('/usr/sbin/ip-full',tmp+'/batch')
        (root/name).write_text(body)
    batch=root/'batch'
    batch.write_text('''#!/bin/sh
echo run >> "$T/events"
if test "$FAIL" = yes; then cat >/dev/null; exit 1; fi
if [ -n "${TEST_MIPS_IP:-}" ]; then
 "$QEMU_MIPS" -L "$MIPS_ROOT" "$TEST_MIPS_IP" "$@"
else
 ip "$@"
fi
rc=$?
[ "$rc" = 0 ] && echo pass >> "$T/passes"
exit "$rc"
''')
    batch.chmod(0o700)
    setup = '''set -eu
test "$(id -u)" = 0
test "$(awk 'NR==1 {print $3}' /proc/self/uid_map)" = 1
test "$(ip -o link |wc -l)" = 1
mount --make-rprivate /
mkdir "$T/net"
for dev in eth0 eth0.2 eth0.3 eth0.8 wlan0 wlan1;do
 ip link add "$dev" type dummy
 mkdir "$T/net/$dev"
done
brctl() {
 case "$1" in
 addbr) ip link add "$2" type bridge ;;
 addif) ip link set "$3" master "$2" ;;
 *) exit 1 ;;
 esac
}
MAC=02:00:00:00:01:10
WAN=eth0.8
WANMAC=02:00:00:00:02:20
cmdline=lan=eth0,eth0.2,eth0.3,eth0.8
LAN_IP=198.18.0.1
LAN_MASK=24
set +e
( . "$T/network" ) || exit 1
( . "$T/ethernet" ) || exit 1
set -e
test "$(ip -o link show master br0 |wc -l)" = 2
ip -o link show master br0 |grep -q 'eth0.2:'
ip -o link show master br0 |grep -q 'eth0.3:'
ip -o -4 addr show br0 |grep -q '198.18.0.1/24'
ip -o link show eth0.8 |grep -q '02:00:00:00:02:20'
ip -o link show br0 |grep -q '02:00:00:00:01:10'
ip -o link show wlan0 |grep -q '02:00:00:00:01:11'
ip -o link show wlan1 |grep -q '02:00:00:00:01:12'
test "$(wc -l < "$T/events")" = 3
'''
    for fail in ['no','yes']:
        env=dict(os.environ, T=tmp, FAIL=fail)
        (root/'events').write_text('')
        (root/'passes').write_text('')
        subprocess.run(['unshare','-Urnm','sh','-c',setup], env=env, check=True,
                       stdout=subprocess.DEVNULL)
        assert len((root/'passes').read_text().splitlines()) == (3 if fail=='no' else 0)
        for f in (root/'net').iterdir():
            f.rmdir()
        (root/'net').rmdir()
print('PASS link batches and fallback, both BSSIDs, WAN clone, no WAN or CPU bridge membership')
