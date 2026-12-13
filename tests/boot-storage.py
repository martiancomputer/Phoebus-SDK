#!/usr/bin/env python3
"""Exercise rootdata selection and failure ordering with synthetic sysfs."""
from pathlib import Path
import os
import subprocess
import tempfile
source = (Path(__file__).resolve().parents[1]/'rootfs/config-storage-init.sh').read_text()
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    for path in ('sys/class/mtd/mtd0','sys/class/mtd/mtd2','sys/class/ubi/ubi0',
                 'sys/class/ubi/ubi0_1','sys/class/ubi/ubi0_0','etc','bin'):
        (root/path).mkdir(parents=True)
    def put(path,value):
        (root/path).write_text(value+'\n')
    put('sys/class/mtd/mtd0/name','boot')
    put('sys/class/mtd/mtd2/name','system')
    put('sys/class/ubi/ubi0/mtd_num','2')
    put('sys/class/ubi/ubi0_0/name','kernel')
    put('sys/class/ubi/ubi0_1/name','rootdata')
    put('etc/nand-data-partition','system')
    for name in ('mount','ubiattach','boot-mark','persistent-config'):
        stub=root/'bin'/name
        stub.write_text('#!/bin/sh\necho "${0##*/} $*" >> "$LOG"\n[ "${0##*/}" != "$FAIL" ]\n')
        stub.chmod(0o755)
    for path in ['/usr/libexec/','/sys/class/','/etc/','/data','/dev/']:
        source=source.replace(path, temp+('/bin/' if path=='/usr/libexec/' else path))
    log=root/'events'
    def run(ok,fail=''):
        log.write_text('')
        r=subprocess.run(['sh','-s'],input=source,text=True,env=dict(os.environ,PATH=str(root/'bin')+':'+os.environ['PATH'],LOG=str(log),FAIL=fail),capture_output=True)
        assert (r.returncode == 0)==ok,(r.stderr,log.read_text())
        return log.read_text()
    success=run(True)
    assert 'ubi0:rootdata ' in success and 'ubiattach' not in success
    assert success.index('mount ')<success.index('rootdata-mounted')<success.index('persistent-config')
    assert 'persistent-config' not in run(False,'mount')
    assert 'persistent-config' in run(False,'persistent-config')
    put('sys/class/ubi/ubi0_1/name','missing')
    assert not run(False)
    put('sys/class/ubi/ubi0_1/name','rootdata')
    put('sys/class/mtd/mtd0/name','system')
    assert not run(False)
    put('sys/class/mtd/mtd0/name','boot')
    put('sys/class/ubi/ubi0/mtd_num','0')
    assert run(False).splitlines()==['ubiattach '+temp+'/dev/ubi_ctrl -m 2']
    put('etc/nand-data-partition','boot')
    assert not run(False)
print('PASS rootdata selection, mount failure, duplicate labels, incorrect attachment, missing volume and invalid partition')
