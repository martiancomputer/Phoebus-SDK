#!/usr/bin/env python3
"""Host regression tests; disposable keys are generated only in TemporaryDirectory."""
import ctypes as C
import hashlib
from pathlib import Path
import subprocess
import tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
HERE=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as td:
 d=Path(td)
 subprocess.run(['cc','-shared','-fPIC','-std=c11','-Wall','-Wextra','-Werror',str(HERE/'trust.c'),str(HERE/'metadata.c'),'-lcrypto','-o',str(d/'test.so')],check=True)
 lib=C.CDLL(str(d/'test.so'))
 err=C.create_string_buffer(256); trust=C.create_string_buffer(8192); snapshot=C.create_string_buffer(65536); pkg=C.create_string_buffer(32768)
 root=Ed25519PrivateKey.generate(); package=Ed25519PrivateKey.generate(); repo=Ed25519PrivateKey.generate(); firmware=Ed25519PrivateKey.generate()
 def pub(k): return k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex()
 def write(name,data):
  (d/name).write_bytes(data); return str(d/name).encode()
 def signed(name,data,k,keyid,domain):
  path=write(name,data)
  sig=write(name+'.sig',f'RPK-SIG-1 {keyid} {k.sign(domain+data).hex()}\n'.encode())
  return path,sig
 def auth(seq=1,state='active',p=package):
  text=f'RPK-AUTH-1\nsequence {seq}\nexpires 9999999999\nkey pkg package {pub(p)} {state}\nkey repo repository {pub(repo)} active\nkey fw firmware {pub(firmware)} active\n'.encode()
  return signed('auth',text,root,'root',b'RPK-AUTH-v1\n')
 lib.rpk_trust_load.argtypes=[C.c_char_p,C.c_char_p,C.c_char_p,C.c_uint64,C.c_uint64,C.c_void_p,C.c_void_p,C.c_uint]
 lib.rpk_verify_local.argtypes=[C.c_void_p,C.c_char_p,C.c_char_p,C.c_void_p,C.c_uint]
 lib.rpk_snapshot_load.argtypes=[C.c_void_p,C.c_char_p,C.c_char_p,C.c_uint64,C.c_uint64,C.c_void_p,C.c_void_p,C.c_uint]
 def load(paths,old=0,time=0):return lib.rpk_trust_load(pub(root).encode(),*paths,old,time,trust,err,256)
 assert load(auth())==0
 lib.rpk_verify_firmware_manifest.argtypes=[C.c_void_p,C.c_char_p,C.c_char_p,C.c_void_p,C.c_uint]
 fm,fs=signed('firmware',b'firmware manifest',firmware,'fw',b'RPK-FIRMWARE-v1\n')
 assert lib.rpk_verify_firmware_manifest(trust,fm,fs,err,256)==0
 fm,fs=signed('firmware',b'firmware manifest',package,'pkg',b'RPK-FIRMWARE-v1\n')
 assert lib.rpk_verify_firmware_manifest(trust,fm,fs,err,256)!=0
 fm,fs=signed('firmware',b'firmware manifest',firmware,'fw',b'RPK-PACKAGE-v1\n')
 assert lib.rpk_verify_firmware_manifest(trust,fm,fs,err,256)!=0

 a,s=signed('archive',b'archive bytes',package,'pkg',b'RPK-PACKAGE-v1\n')
 assert lib.rpk_verify_local(trust,a,s,err,256)==0
 (d/'archive').write_bytes(b'archive bytez')
 assert lib.rpk_verify_local(trust,a,s,err,256)!=0
 (d/'archive').write_bytes(b'archive bytes')
 assert load(auth(),old=1)!=0
 assert load(auth(),time=9999999999)!=0
 assert load(auth(2,'revoked'),old=1)==0
 assert lib.rpk_verify_local(trust,a,s,err,256)!=0
 new=Ed25519PrivateKey.generate()
 assert load(auth(3,p=new),old=2)==0
 assert lib.rpk_verify_local(trust,a,s,err,256)!=0
 a,s=signed('archive',b'archive bytes',new,'pkg',b'RPK-PACKAGE-v1\n')
 assert lib.rpk_verify_local(trust,a,s,err,256)==0
 a,s=signed('archive',b'archive bytes',new,'pkg',b'RPK-SNAPSHOT-v1\n')
 assert lib.rpk_verify_local(trust,a,s,err,256)!=0
 data=b'RPK-SNAPSHOT-1\nsequence 4\nexpires 9999999999\npackage foo 1 '+b'a'*64+b' 12 foo.pkg.tar.zst\n'
 a,s=signed('snapshot',data,repo,'repo',b'RPK-SNAPSHOT-v1\n')
 assert lib.rpk_snapshot_load(trust,a,s,0,0,snapshot,err,256)==0
 assert lib.rpk_snapshot_load(trust,a,s,4,0,snapshot,err,256)!=0
 data=b'pkgname = foo\npkgver = 1\narch = mips\nisa = mips32r2\nendian = big\nfloat_abi = soft\nlibc = musl\nloader = /lib/ld-musl-mips.so.1\nos_abi_min = 1\nos_abi_max = 1\nsize = 3\nfile_count = 1\n'
 assert lib.rpk_pkginfo_parse(data,len(data),pkg,err,256)==0
 bad=data+b'pkgname = twice\n'
 assert lib.rpk_pkginfo_parse(bad,len(bad),pkg,err,256)!=0
 (d/'payload').mkdir();(d/'payload'/'foo').write_bytes(b'foo')
 mt=b'RPK-MTREE-1\n'+hashlib.sha256(b'foo').hexdigest().encode()+b' 3 foo\n'
 path=str(d/'payload').encode()
 assert lib.rpk_mtree_verify(path,mt,len(mt),err,256)==0,err.value
 (d/'payload'/'foo').write_bytes(b'bar')
 assert lib.rpk_mtree_verify(path,mt,len(mt),err,256)!=0
 (d/'payload'/'foo').write_bytes(b'foo');(d/'payload'/'extra').write_bytes(b'x')
 assert lib.rpk_mtree_verify(path,mt,len(mt),err,256)!=0
 (d/'payload'/'extra').unlink()
 (d/'payload'/'link').symlink_to('foo')
 link=b'foo'
 links=mt+hashlib.sha256(link).hexdigest().encode()+b' 3 link\n'
 assert lib.rpk_mtree_verify(path,links,len(links),err,256)==0,err.value
 (d/'payload'/'link').unlink();(d/'payload'/'link').symlink_to('../outside')
 evil=mt+hashlib.sha256(b'../outside').hexdigest().encode()+b' 10 link\n'
 assert lib.rpk_mtree_verify(path,evil,len(evil),err,256)!=0
 (d/'payload'/'link').unlink();(d/'payload'/'link').symlink_to('x/../outside')
 (d/'payload'/'x').symlink_to('.')
 (d/'outside').write_bytes(b'outside')
 evil=mt+hashlib.sha256(b'x/../outside').hexdigest().encode()+b' 12 link\n'+hashlib.sha256(b'.').hexdigest().encode()+b' 1 x\n'
 assert lib.rpk_mtree_verify(path,evil,len(evil),err,256)!=0
 print('trust/metadata: valid signatures, domain separation, tamper, replay, expiry, revocation, rotation, snapshots, PKGINFO and MTREE passed')
