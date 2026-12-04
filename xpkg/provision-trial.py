#!/usr/bin/env python3
"""Generate local trial trust and signed demo: CONFIG REPOSITORY [--cc CROSS_CC]."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
p = argparse.ArgumentParser(description=__doc__)
p.add_argument('config', type=Path)
p.add_argument('repository', type=Path)
p.add_argument('--cc', default=os.environ.get('CC', 'mips-buildroot-linux-gnu-gcc'))
a = p.parse_args()
keys = Path(__file__).resolve().parent.parent/'secrets/rpk'
keys.mkdir(parents=True, exist_ok=True, mode=0o700)
os.chmod(keys, 0o700)
a.config.mkdir(parents=True, exist_ok=True)
a.repository.mkdir(parents=True, exist_ok=True)
material = {}
for role in ('root', 'package', 'repository'):
    path = keys/(role+'.pem')
    if path.is_symlink():
        raise SystemExit('refusing symlink key')
    if not path.exists():
        key = Ed25519PrivateKey.generate()
        data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        with os.fdopen(os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), 'wb') as output:
            output.write(data)
    os.chmod(path, 0o600)
    material[role] = serialization.load_pem_private_key(path.read_bytes(), password=None)
def pub(role):
    return material[role].public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
def sign(role, domain, body, path):
    path.write_text('RPK-SIG-1 '+role+' '+material[role].sign(domain+body).hex()+'\n')
(a.config/'root.pub').write_text(pub('root')+'\n')
auth = ('RPK-AUTH-1\nsequence 1\nexpires 4102444800\n'+''.join('key '+r+' '+r+' '+pub(r)+' active\n' for r in ('package','repository'))).encode()
(a.config/'authorization').write_bytes(auth)
sign('root', b'RPK-AUTH-v1\n', auth, a.config/'authorization.sig')
with tempfile.TemporaryDirectory() as temp:
    temp = Path(temp)
    (temp/'demo.c').write_text('#include <stdio.h>\nint main(void){puts("RPK verified RAM-only demo");return 0;}\n')
    subprocess.run([a.cc, '-Os', '-s', str(temp/'demo.c'), '-o', str(temp/'demo')], check=True)
    payload = (temp/'demo').read_bytes()
    info = ('pkgname = rpk-demo\npkgver = 1.0\npkgdesc = Verified RAM-only demo\narch = mips\nisa = mips32\nendian = big\nfloat_abi = hard-float-fpxx\nlibc = glibc-2.41\nloader = glibc-2.41-ld.so.1\nos_abi_min = 1\nos_abi_max = 1\ninstalled_bytes = '+str(len(payload))+'\nfile_count = 1\n').encode()
    mtree = ('RPK-MTREE-1\n'+hashlib.sha256(payload).hexdigest()+' '+str(len(payload))+' usr/local/bin/rpk-demo\n').encode()
    with tarfile.open(temp/'demo.tar', 'w', format=tarfile.USTAR_FORMAT) as tar:
        for name, data, mode in (('.PKGINFO', info, 0o644),('.MTREE', mtree, 0o644),('usr/local/bin/rpk-demo',payload,0o755)):
            member = tarfile.TarInfo(name)
            member.size, member.mode, member.uid, member.gid, member.mtime = len(data), mode, 0, 0, 0
            tar.addfile(member, io.BytesIO(data))
    package = a.repository/'rpk-demo-1.0.pkg.tar.zst'
    package.write_bytes(subprocess.run(['zstd','-q','-c','--zstd=wlog=20',str(temp/'demo.tar')], check=True, stdout=subprocess.PIPE).stdout)
    body = package.read_bytes()
    sign('package', b'RPK-PACKAGE-v1\n', body, Path(str(package)+'.sig'))
    snapshot = ('RPK-SNAPSHOT-1\nsequence 1\nexpires 4102444800\npackage rpk-demo 1.0 '+hashlib.sha256(body).hexdigest()+' '+str(len(body))+' '+package.name+'\n').encode()
    (a.repository/'snapshot').write_bytes(snapshot)
    sign('repository', b'RPK-SNAPSHOT-v1\n', snapshot, a.repository/'snapshot.sig')
print('Provisioned public trial trust and demo; private keys remain local.')
