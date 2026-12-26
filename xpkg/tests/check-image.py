#!/usr/bin/env python3
"""Validate RPK artifacts from the actual packed initramfs without printing keys."""
import hashlib
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import tempfile

archive, staging = map(Path, sys.argv[1:3])
data=archive.read_bytes(); offset=0; entries={}
while offset+110<=len(data):
    header=data[offset:offset+110]
    assert header[:6]==b'070701'
    f=[int(header[i:i+8],16) for i in range(6,110,8)]
    mode,uid,gid,size,length=f[1],f[2],f[3],f[6],f[11]
    begin=offset+110
    name=data[begin:begin+length-1].decode().removeprefix('./')
    begin=(begin+length+3)&~3
    if name=='TRAILER!!!':break
    entries[name]=(mode,uid,gid,data[begin:begin+size])
    offset=(begin+size+3)&~3
else:raise AssertionError('archive missing trailer')
with tempfile.TemporaryDirectory(prefix='rpk-image-') as temp:
    root=Path(temp); image=root/'system.sqfs'; image.write_bytes(entries['system.sqfs'][3])
    subprocess.run(['unsquashfs','-no-progress','-d',str(root/'programs'),str(image)],check=True,stdout=subprocess.DEVNULL)
    for file in (root/'programs').rglob('*'):
        if file.is_symlink():body=str(file.readlink()).encode()
        elif file.is_file():body=file.read_bytes()
        else:continue
        entries[str(file.relative_to(root/'programs'))]=(file.lstat().st_mode,0,0,body)
    # Check the actual early archive and compressed /system contents.
    for name in ('etc/busybox.conf', 'etc/hosts', 'etc/profile',
                 'usr/share/factory/etc/busybox.conf', 'usr/share/factory/etc/hosts',
                 'bin/busybox', 'etc/kernel-release', 'usr/share/firmware-release'):
        mode,uid,gid,body=entries[name]
        assert stat.S_ISREG(mode) and (uid,gid)==(0,0) and not mode&0o022,name
        assert body==(staging/name).read_bytes(),name
    # Non-root extraction strips setuid. Inspect the filesystem metadata itself.
    listing=subprocess.check_output(['unsquashfs','-lln',str(image),'bin/busybox'],text=True)
    assert re.search(r'^-rwsr-xr-x\s+0/0\s+.*\s+squashfs-root/bin/busybox$',listing,re.M),listing
    assert b'cannot resolve BusyBox executable' in entries['bin/busybox'][3]
    assert not entries['rescue/busybox'][0]&0o6022
    assert b'trap ' in entries['init'][3] and b'trap ' in entries['init-stage2'][3]
    assert entries['init-stage2'][3]==(staging/'init').read_bytes()
    release=entries['etc/kernel-release'][3].decode().strip()
    modules=[n for n in entries if n.startswith('lib/modules/') and n.endswith('.ko')]
    assert modules and all(n.startswith('lib/modules/'+release+'/') for n in modules)
    fc='lib/modules/'+release+'/kernel/drivers/net/ethernet/realtek/rtk_fc.ko'
    assert entries[fc][3]==(staging/fc).read_bytes()
    assert b'vermagic='+release.encode()+b' ' in entries[fc][3]
    print('PASS packed recovery, BusyBox policy, loopback, release identity and FleetConntrack module')
    alias=entries['usr/bin/rpk']
    assert stat.S_ISLNK(alias[0]) and alias[1:3]==(0,0) and alias[3]==b'xpkg'
    assert (staging/'usr/bin/rpk').readlink()==Path('xpkg')
    required=['usr/bin/xpkg','etc/rpk/root.pub','etc/rpk/authorization','etc/rpk/authorization.sig','etc/rpk/abi','etc/rpk/repository.conf','usr/share/rpk/trial/rpk-demo-1.0.pkg.tar.zst','usr/share/rpk/trial/rpk-demo-1.0.pkg.tar.zst.sig','etc/profile','etc/s6/sv/rc-bootstrap/run']
    for name in required:
        mode,uid,gid,body=entries[name]
        assert uid==gid==0 and not mode&0o6022,name
        assert body==(staging/name).read_bytes(),('stale RPK image artifact',name)
    body=entries['usr/bin/xpkg'][3]
    assert len(body)<4*1024*1024 and body[:6]==b'\x7fELF\x01\x02'
    assert struct.unpack_from('>H',body,18)[0]==8
    phoff=struct.unpack_from('>I',body,28)[0]; count=struct.unpack_from('>H',body,44)[0]
    found=False
    for i in range(count):
        typ,off=struct.unpack_from('>II',body,phoff+32*i)
        if typ==0x70000003:
            assert body[off+4:off+8]==bytes([1,1,0,5]),'unexpected RPK FPXX ABI'
            found=True
    assert found
    assert re.fullmatch(b'[0-9a-f]{64}\n?',entries['etc/rpk/root.pub'][3])
    assert b'hard-float-fpxx' in entries['etc/rpk/abi'][3]
    assert entries['usr/local'][3]==b'/run/rpk/current/tree'
    assert b'/run/rpk/bin:' in entries['etc/profile'][3]
    assert b'/usr/bin/xpkg --prepare-ram' in entries['init-stage2'][3]
    assert b'/usr/bin/xpkg boot-services' in entries['etc/s6/sv/rc-bootstrap/run'][3]
    for name,(_,_,_,content) in entries.items():
        if name.startswith(('etc/rpk/','usr/share/rpk/')):
            assert not name.endswith(('.pem','.key')) and b'PRIVATE KEY' not in content,('private signing key embedded',name)
    print('PASS actual XPKG image and rpk compatibility link: current binary/public trust/demo, MIPS FPXX ABI, RAM boot hooks, command projection, no private signing keys')
    print('XPKG bytes',len(body),'SHA256',hashlib.sha256(body).hexdigest())
