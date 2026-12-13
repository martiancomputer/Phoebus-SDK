#!/usr/bin/env python3
"""Check the real s6 handoff and the network readback with inert local fixtures."""
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1] / 'rootfs'
boot = (root / 'etc/s6/sv/rc-bootstrap/run').read_text()
init = (root / 'init').read_text()
assert 'userspace_ready' not in init
assert init.index('config-storage-init') < init.index('compile_pid=$!') < init.index('xpkg --prepare-ram')
assert init.index('xpkg --prepare-ram') < init.index('wait "$compile_pid"') < init.index('exec s6-svscan -t0')
for failure in ('none', 'missing-db', 'init', 'gpio-daemon', 'restore', 'ok-all',
                'services', 'boot-services', 'system-ready'):
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        if failure != 'missing-db':
            (tmp/'s6-rc/compiled').mkdir(parents=True)
        ready = tmp/'ready'
        ready.write_text('0\n')
        events = tmp/'events'
        (tmp/'bin').mkdir()
        stub = tmp/'stub'
        stub.write_text('''#!/bin/sh
for arg; do last=$arg; done
case "${0##*/}" in
    s6-rc-init) last=init ;;
    s6-svc) last=stop ;;
esac
case "$last" in
    gpio-daemon|ok-all|services|restore)
        [ -e "$DIR/phoebus-booting" ] || exit 9 ;;
    boot-services|system-ready)
        [ ! -e "$DIR/phoebus-booting" ] || exit 10 ;;
esac
echo "$last" >> "$EVENTS"
[ "$last" != "$FAIL" ] || exit 2
exit 0
''')
        stub.chmod(0o700)
        for name in ('s6-rc', 's6-rc-init', 's6-svc'):
            (tmp/'bin'/name).symlink_to(stub)
        script = boot.replace('/run/',t+'/').replace('/sys/bus/platform/devices/boot-leds/userspace_ready',str(ready))
        script = script.replace('/bin/sh /etc/s6/scripts/restore-confirmed',str(stub)+' restore')
        script = script.replace('/usr/sbin/config-store --start-services',str(stub)+' services')
        script = script.replace('/usr/libexec/boot-mark',str(stub)).replace('/usr/bin/xpkg',str(stub))
        env = dict(os.environ, DIR=t, EVENTS=str(events), FAIL=failure, PATH=t+'/bin:'+os.environ['PATH'])
        result = subprocess.run(['sh','-c',script],env=env,capture_output=True,text=True)
        success = failure in ('none', 'gpio-daemon', 'boot-services', 'system-ready')
        calls = events.read_text().splitlines()
        assert (result.returncode == 0) == success, (failure, calls, result)
        assert calls[-1] == 'stop'
        assert ('boot-services' in calls) == success, (failure, calls)
        if success:
            assert calls == ['init','gpio-daemon','restore','ok-all','services',
                             'system-ready','boot-services','stop'],calls
        assert (ready.read_text().strip() == '1') == success
        assert (tmp/'phoebus-booting').exists() == (failure in ('restore','ok-all','services'))

with tempfile.TemporaryDirectory() as t:
    script=(root/'etc/s6/scripts/network-up').read_text()
    script=script[script.index('CONNTRACK_MAX='):script.index('/usr/libexec/boot-mark conntrack-ready')]
    script=script.replace('/proc/sys/net/netfilter/',t+'/')
    subprocess.run(['sh','-ec',script],check=True)
    values=list(Path(t).glob('nf_conntrack*'))
    assert len(values)==14
    result=subprocess.run(['sh','-ec',script.replace('actual=$(cat "$@")','actual=$(echo bad)')],capture_output=True)
    assert result.returncode != 0
print('PASS XPKG success-only activation, one-shot exit status, early LED start, failure indicators, optional GPIO, readiness barrier and batched sysctl verification')
