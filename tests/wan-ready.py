#!/usr/bin/env python3
"""Exercise the WAN admission barrier with real netlink and inotify events."""
import os
from pathlib import Path
import subprocess
import tempfile
import time
import sys

if os.environ.get('WAN_READY_PRIVATE') != '1':
    subprocess.run(['unshare','-Urnm',sys.executable, str(Path(__file__).resolve())],
                   env=dict(os.environ,WAN_READY_PRIVATE='1'), check=True)
    raise SystemExit
assert Path('/proc/self/uid_map').read_text().split()[::2] == ['0','1']
def run(*args):
    subprocess.run(args,check=True)
run('mount','--make-rprivate','/')
run('mount','-t','tmpfs','tmpfs','/run')
run('mount','-t','sysfs','sysfs','/sys')
Path('/run/resolver').mkdir()
Path('/run/wan_iface').write_text('gate0')
source=Path(__file__).resolve().parents[1]/'rootfs/wan-exec.c'
with tempfile.TemporaryDirectory() as tmp:
    # The test host is not freshly booted. Replace only the deadline constants.
    s=source.read_text().replace('now + 15000','now + 1200').replace('28000','INT64_MAX').replace('link_deadline = 18000','link_deadline = now + 650')
    program=Path(tmp)/'test'
    subprocess.run(['cc','-O2','-Wall','-Wextra','-Werror','-include','stdint.h',
                    '-x','c','-','-o',program],input=s,text=True,check=True)
    def wait(mode='dhcp'):
        return subprocess.Popen([program,'--wait-ready',mode])
    def blocked(child):
        time.sleep(.08)
        assert child.poll() is None
    child=wait()
    blocked(child)
    run('ip','link','add','gate0','type','dummy')
    run('ip','link','set','gate0','up')
    run('ip','addr','add','192.0.2.2/24','dev','gate0')
    blocked(child)
    run('ip','route','add','default','via','192.0.2.1','dev','gate0')
    blocked(child)
    assert wait('configured').wait(timeout=2)==0
    marker=Path('/run/resolver/wan-bound')
    # Let the short no-carrier deadline expire. With a link but no
    # completed DHCP callback, the longer deadline must still apply.
    time.sleep(.44)
    assert child.poll() is None
    marker.write_text('other0')
    blocked(child)
    new=marker.with_suffix('.new')
    new.write_text('gate0')
    new.replace(marker)
    assert child.wait(timeout=2)==0
    assert wait().wait(timeout=2)==0
    run('ip','link','set','gate0','down')
    t=time.monotonic()
    child=wait()
    blocked(child)
    assert child.wait(timeout=3)==1 and 0.55<time.monotonic()-t<1.1
    run('ip','link','set','gate0','up')
    if 'default' in subprocess.check_output(['ip','route'],text=True):
        run('ip','route','del','default','dev','gate0')
    child=wait()
    blocked(child)
    run('ip','route','replace','default','via','192.0.2.1','dev','gate0')
    assert child.wait(timeout=2)==0
print('PASS carrier, address, late gateway, early and late lease hooks, stale interface, static mode and offline deadline')
