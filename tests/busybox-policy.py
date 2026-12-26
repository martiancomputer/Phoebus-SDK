#!/usr/bin/env python3
"""Check a staged MIPS BusyBox without making changes on a live board."""
import os, subprocess, sys, tempfile
from pathlib import Path
root = Path(sys.argv[1]).resolve()
qemu = os.environ.get('QEMU_MIPS','qemu-mips')
bb = root/'bin/busybox'
policy = root/'etc/busybox.conf'
assert not policy.is_symlink() and policy.stat().st_mode & 0o022 == 0
assert bb.stat().st_mode & 0o7777 == 0o4755
assert os.getuid() != 0, 'Run as a regular build user'
def run(*args, as_root=False, expect=True):
    cmd = (['unshare','-Ur'] if as_root else [])+[qemu,'-L',str(root),str(bb),*args]
    r = subprocess.run(cmd,capture_output=True,text=True,timeout=15)
    assert (r.returncode == 0) == expect, (args, r.stderr[:120])
    return r
assert run('id','-u').stdout.strip() == str(os.getuid())
assert run('id','-u',as_root=True).stdout.strip() == '0'
names = set(run('--list').stdout.splitlines())
for opt in ('--help','--version','--list-full'):
    run(opt)
entries = dict(l.replace(' ','').split('=') for l in policy.read_text().splitlines() if '=' in l)
assert set(entries) <= names
for n in ('login','crontab','wall','vlock'):
    assert entries[n] == '---root.0'
    assert 'must be root' in run(n,expect=False).stderr
for n in ('mount','findfs'):
    assert entries[n] == 'xxxroot.0'
for n in ('su','passwd','ping','ping6','traceroute','traceroute6'):
    assert entries[n] == 'sxxroot.0'
with tempfile.TemporaryDirectory() as tmp:
    dest=Path(tmp)
    for mode in (0o500,0o700):
        dest.chmod(mode)
        for flags in ([],['-s']):
            assert 'must be root' in run('--install',*flags,tmp,expect=False).stderr
            assert not list(dest.iterdir())
    run('--install','-s',tmp,as_root=True)
    assert (dest/'sh').is_symlink() and (dest/'su').is_symlink()
    assert all(f.is_symlink() for f in dest.iterdir())
print('PASS MIPS dispatch, root-only installer, ordinary and namespace root, policy for 12 applets, applet count',len(names))
