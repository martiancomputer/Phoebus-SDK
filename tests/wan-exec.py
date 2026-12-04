#!/usr/bin/env python3
"""Use an isolated network namespace; never change host network interfaces."""
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
binary=Path(sys.argv[1]).resolve()
if os.environ.get('WAN_EXEC_NETNS')!='1':
    subprocess.run(['unshare','-Urmn',sys.executable,str(Path(__file__).resolve()),str(binary)],env=dict(os.environ,WAN_EXEC_NETNS='1'),check=True)
    raise SystemExit()
assert Path('/proc/self/uid_map').read_text().split()[::2]==['0','1']
subprocess.run(['mount','--make-rprivate','/'],check=True)
subprocess.run(['mount','-t','sysfs','sysfs','/sys'],check=True)
ip=shutil.which('ip')
assert ip,'ip tool required'
subprocess.run([ip,'link','add','gate0','type','dummy'],check=True)
with tempfile.TemporaryDirectory() as directory:
    root=Path(directory); log=root/'started'; worker=root/'worker'
    worker.write_text('#!/bin/sh\necho $$ >> "$1"\ntrap "exit 0" TERM INT\nwhile :; do sleep 60 & wait $!; done\n')
    worker.chmod(0o700)
    with (root/'stderr').open('w') as errors:
        gate=subprocess.Popen([str(binary),'--interface','gate0','--',str(worker),str(log)],stderr=errors)
        try:
            time.sleep(.2);assert not log.exists(),'client started without carrier'
            def count():return len(log.read_text().splitlines()) if log.exists() else 0
            def wait_count(number):
                deadline=time.monotonic()+3
                while count()!=number and time.monotonic()<deadline:time.sleep(.02)
                assert count()==number,(count(),number)
            subprocess.run([ip,'link','set','gate0','up'],check=True);wait_count(1)
            subprocess.run([ip,'link','set','gate0','down'],check=True)
            time.sleep(.3)
            before=Path(f'/proc/{gate.pid}/stat').read_text().split()
            time.sleep(1)
            after=Path(f'/proc/{gate.pid}/stat').read_text().split()
            assert int(after[13])+int(after[14])-int(before[13])-int(before[14])<=2,'offline CPU activity'
            assert count()==1,'offline restart occurred'
            subprocess.run([ip,'link','set','gate0','up'],check=True);wait_count(2)
            gate.send_signal(signal.SIGTERM);assert gate.wait(timeout=4)==0
        finally:
            if gate.poll() is None:gate.kill();gate.wait()
print('PASS: no offline child/retries; event-driven start/stop/reconnect; idle CPU and graceful shutdown')
