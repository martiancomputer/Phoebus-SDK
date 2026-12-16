#!/usr/bin/env python3
"""Exercise the saved-country preflight without accessing the host's radios."""
from pathlib import Path
import tempfile
import subprocess
import os
script=(Path(__file__).resolve().parents[1]/'rootfs/etc/s6/scripts/network-up').read_text()
block=script[script.index('boot_country()'):script.index('# Match the measured')]
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    iw=root/'iw'
    iw.write_text('#!/bin/sh\necho "$*" >> "$LOG"\nexit "${RESULT:-0}"\n')
    iw.chmod(0o700)
    code=block.replace('/etc/',tmp+'/').replace('/usr/sbin/iw',str(iw)).replace('/usr/libexec/boot-mark','echo')
    first=root/'hostapd.conf'
    second=root/'hostapd-2g.conf'
    log=root/'calls'
    def run(want=None,rc=0):
        log.write_text('')
        p=subprocess.run(['sh','-ec',code],env=dict(os.environ,LOG=str(log),RESULT=str(rc)),capture_output=True,text=True,check=True)
        assert log.read_text().splitlines()==([f'reg set {want}'] if want else []),p
        assert ('country-requested' in p.stdout)==bool(want and not rc)
    first.write_text('country_code=IN\n')
    run()
    second.write_text('country_code=IN\n')
    run('IN')
    run('IN',1)
    for bad in ('US','IN\ncountry_code=IN','in','IN;true','00',''):
        second.write_text('country_code='+bad+'\n')
        run()
    second.write_text('country_code=IN\n')
    (root/'hostapd-iot2.conf').write_text('country_code=GB\n')
    run()
    (root/'hostapd-iot2.conf').unlink()
    second.unlink()
    second.symlink_to(first)
    run()
print('PASS common saved country, missing, mismatched, malformed, symlink, failed request and duplicate settings')
