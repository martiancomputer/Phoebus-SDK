#!/usr/bin/env python3
"""Check the real callback in an isolated network, with disposable DNS files."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

if os.environ.get('RENEW_NETNS') != '1':
    subprocess.run(['unshare','-Urnm',sys.executable,str(Path(__file__).resolve())],
                   env=dict(os.environ,RENEW_NETNS='1'),check=True)
    raise SystemExit
assert Path('/proc/self/uid_map').read_text().split()[::2]==['0','1']
ip=shutil.which('ip')
def run(*args):
    return subprocess.check_output([ip,*args], text=True)
run('link','set','lo','up')
run('link','add','wan-test','type','dummy')
run('link','set','wan-test','up')
run('-6','addr','add','2001:db8::7/64','dev','wan-test','nodad')
run('route','add','default','dev','lo','metric','500')
script=(Path(__file__).resolve().parents[1]/'rootfs/usr/share/udhcpc/default.script').read_text()
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    stub=root/'ip'
    stub.write_text('#!/bin/sh\necho "$@" >> "$IP_LOG"\nexec '+ip+' "$@"\n')
    stub.chmod(0o700)
    script=script.replace('/usr/sbin/ip-full',str(stub)).replace('/etc/resolv.',str(root/'resolv.'))
    script=script.replace('/run/resolver',str(root))
    hook=root/'config-store'
    hook.write_text('#!/bin/sh\necho "$@" >> "$IP_LOG"\n')
    hook.chmod(0o700)
    script=script.replace('/usr/sbin/config-store',str(hook)).replace('/usr/libexec/boot-mark','/bin/true')
    for name in ('/usr/sbin/gpioctl','logger -t'):
        script=script.replace(name,':')
    log=root/'log'
    def lease(action,addr='192.0.2.10',gateway='192.0.2.1'):
        subprocess.run(['sh','-s','--',action],input=script,text=True,check=True,
                       env=dict(PATH=tmp+':'+os.environ['PATH'],IP_LOG=str(log),interface='wan-test',
                                ip=addr,mask='24',router=gateway,dns='192.0.2.53'))
    lease('bound')
    assert (root/'wan-bound').read_text()=='wan-test'
    assert log.read_text().count('--wan-bound wan-test') == 1
    log.write_text('')
    lease('renew')
    assert '--wan-bound' not in log.read_text()
    assert not any('flush' in x or ' del ' in x for x in log.read_text().splitlines()),'disruptive renewal'
    assert '2001:db8::7' in run('-6','addr','show','dev','wan-test')
    assert 'metric 500' in run('route','show','default')
    assert (root/'resolv.conf').read_text()=='nameserver 192.0.2.53\n'
    lease('renew','192.0.2.12','192.0.2.2')
    assert log.read_text().count('--wan-bound wan-test') == 1
    current=run('-4','addr','show','dev','wan-test')
    assert '192.0.2.12/24' in current and '192.0.2.10/24' not in current
    assert 'via 192.0.2.2' in run('route','show','default')
    lease('deconfig')
    assert not (root/'wan-bound').exists()
    assert '192.0.2.12/24' not in run('-4','addr','show','dev','wan-test')
    assert '2001:db8::7' in run('-6','addr','show','dev','wan-test')
print('PASS unchanged renewals, replacement lease, unrelated routes and IPv6')
