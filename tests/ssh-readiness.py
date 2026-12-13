#!/usr/bin/env python3
"""Test Dropbear PID publication with isolated files and the actual waiter."""
from pathlib import Path
import os
import subprocess
import tempfile
import time

root = Path(__file__).resolve().parents[1] / 'rootfs'
with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp)
    waiter = base / 'ssh-config'
    pid = base / 'dropbear.pid'
    src = (root / 'ssh-config.c').read_text()
    src = src.replace('/var/run',tmp).replace('s.st_uid||','s.st_uid!=geteuid()||')
    src = src.replace('argc!=3||geteuid()', 'argc!=3')
    subprocess.run(['cc','-Werror','-Wall','-Wextra','-fsanitize=undefined',
                    '-x','c','-','-o',waiter],text=True,input=src,check=True)
    command = [waiter, '--wait-listener', str(os.getpid())]
    def publish(path, value):
        path.write_text(str(value)+'\n')
        path.chmod(0o600)
    publish(pid, os.getpid())
    subprocess.run(command,check=True,timeout=3)
    publish(pid, os.getpid()+1)
    child = subprocess.Popen(command)
    time.sleep(.08)
    publish(base/'noise', os.getpid())
    assert child.poll() is None
    publish(base/'next',os.getpid())
    (base/'next').replace(pid)
    assert child.wait(timeout=3)==0
    pid.unlink()
    child = subprocess.Popen(command)
    time.sleep(.08)
    pid.touch(mode=0o600)
    publish(pid,os.getpid())
    assert child.wait(timeout=3)==0
    pid.rename(base/'outside')
    pid.symlink_to(base/'outside')
    start = time.monotonic()
    assert subprocess.run(command,timeout=4).returncode==1
    assert time.monotonic()-start>=1.9
    boot = (root/'usr/libexec/ssh-start').read_text()
    assert '--wait-listener' in boot and 'sleep ' not in boot
    assert 'server.good' in boot and '/proc/net/tcp6' in boot
print('PASS SSH readiness, both startup orders, stale PID, unrelated events, symlink and bounded timeout')
