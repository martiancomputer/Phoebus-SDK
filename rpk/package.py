#!/usr/bin/env python3
"""Build a signed precompiled RPK: --root ROOT --metadata PKGINFO --output FILE --key PEM --key-id ID.

ROOT contains usr/local payload. Metadata uses the target's `key = value`
syntax; installed_bytes and file_count are computed rather than trusted.
Requires host Python cryptography and zstd. Never executes payload files.
"""
import argparse
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile
import tempfile
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

LIMIT = 24 * 1024 * 1024
CAPS = dict(pkgname=64,pkgver=64,pkgdesc=256,arch=32,isa=32,endian=16,float_abi=32,libc=64,loader=128,os_abi_min=64,os_abi_max=64,kernel=128,module_abi=128)
REPEATED = {'depend','provides','conflict','group','backup'}
REQUIRED = {'pkgname','pkgver','arch','isa','endian','float_abi','libc','loader','os_abi_min','os_abi_max'}

def safe(path):
    return bool(path) and len(path.encode()) < 256 and not path.startswith('/') and all(part not in ('','.','..') for part in path.split('/')) and all(33 <= ord(c) <= 126 and c != '\\' for c in path)

def parse_metadata(data):
    if not data or len(data)>65536 or b'\0' in data:
        raise ValueError('invalid metadata size')
    result={}; repeat={}
    for line in data.decode('ascii').splitlines():
        if not line or line.startswith('#'): continue
        if ' = ' not in line: raise ValueError('metadata requires key = value')
        key,value=line.split(' = ',1)
        if key in ('size','installed_bytes','file_count'): continue
        if not value or any(ord(c)<32 or ord(c)>126 for c in value): raise ValueError('invalid metadata value')
        if key in CAPS:
            if key in result or len(value)>=CAPS[key]: raise ValueError('duplicate or oversized metadata field')
            result[key]=value
        elif key in REPEATED:
            values=repeat.setdefault(key,[])
            if len(values)>=32 or value in values or len(value)>= (256 if key=='backup' else 128): raise ValueError('invalid repeated field')
            if key=='backup' and (not safe(value) or not value.startswith('usr/local/etc/')): raise ValueError('backup must name usr/local/etc payload')
            values.append(value)
        else: raise ValueError('unknown metadata field: '+key)
    if not REQUIRED.issubset(result): raise ValueError('required metadata missing')
    if not re.fullmatch('[a-z0-9_+.-]+',result['pkgname']): raise ValueError('invalid package name')
    if any(c.isspace() for c in result['pkgver']): raise ValueError('version must be one token')
    return result,repeat

def sign(keypath,keyid,domain,body,destination):
    if not re.fullmatch('[A-Za-z0-9_-]{1,32}',keyid): raise ValueError('invalid signer key ID')
    key=serialization.load_pem_private_key(Path(keypath).read_bytes(),password=None)
    if not isinstance(key,Ed25519PrivateKey): raise ValueError('an Ed25519 private key is required')
    Path(destination).write_text('RPK-SIG-1 '+keyid+' '+key.sign(domain+body).hex()+'\n')

def build(root,metadata,output,key,keyid):
    root=Path(root); output=Path(output)
    fields,repeated=parse_metadata(Path(metadata).read_bytes())
    entries=[]; total=0
    def visit(directory,relative):
        nonlocal total
        for child in sorted(os.scandir(directory),key=lambda item:item.name):
            path=relative+'/'+child.name if relative else child.name
            if not safe(path) or not (path in ('usr','usr/local') or path.startswith('usr/local/')): raise ValueError('payload outside usr/local or unsafe path')
            mode=child.stat(follow_symlinks=False).st_mode
            if mode & (stat.S_ISUID|stat.S_ISGID): raise ValueError('set-ID payload is forbidden')
            if stat.S_ISDIR(mode):
                entries.append((path,None,0o755,None));visit(child.path,path)
            elif stat.S_ISREG(mode):
                if child.stat(follow_symlinks=False).st_size>LIMIT-total: raise ValueError('payload exceeds RAM bound')
                data=Path(child.path).read_bytes();total+=len(data)
                entries.append((path,data,0o755 if mode&0o111 else 0o644,None))
            elif stat.S_ISLNK(mode):
                target=os.readlink(child.path)
                if not target or target.startswith('/') or len(target)>=256 or any(ord(c)<33 or ord(c)>126 or c=='\\' for c in target): raise ValueError('unsafe symlink target')
                resolved=[]
                for part in (str(PurePosixPath(path).parent)+'/'+target).split('/'):
                    if part in ('','.'):continue
                    if part=='..':
                        if not resolved: raise ValueError('symlink escapes package')
                        resolved.pop()
                    else:resolved.append(part)
                if resolved[:2]!=['usr','local']: raise ValueError('symlink escapes usr/local')
                data=target.encode();total+=len(data);entries.append((path,data,0o777,target))
            else: raise ValueError('special payload files forbidden')
            if len(entries)+2>2048 or total>LIMIT: raise ValueError('package resource bound')
    visit(root,'')
    entries.sort(key=lambda entry:entry[0])
    files=[entry for entry in entries if entry[1] is not None]
    bypath={path:(data,target) for path,data,mode,target in files}
    for path in repeated.get('backup',[]):
        if path not in bypath or bypath[path][1] is not None: raise ValueError('backup must name a regular payload file')
    info=''.join(k+' = '+v+'\n' for k,v in fields.items())+''.join(k+' = '+v+'\n' for k,values in repeated.items() for v in values)+'installed_bytes = '+str(sum(len(data) for path,data,mode,target in files if target is None))+'\nfile_count = '+str(len(entries))+'\n'
    mtree='RPK-MTREE-1\n'+''.join(hashlib.sha256(data).hexdigest()+' '+str(len(data))+' '+path+'\n' for path,data,mode,target in files)
    if len(info.encode())>65536 or len(mtree.encode())>65536: raise ValueError('metadata exceeds bound')
    output.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory() as temporary:
        archive=Path(temporary)/'package.tar'
        with tarfile.open(archive,'w',format=tarfile.USTAR_FORMAT) as tar:
            for path,data,mode,target in [('.PKGINFO',info.encode(),0o644,None),('.MTREE',mtree.encode(),0o644,None)]+entries:
                member=tarfile.TarInfo(path);member.mode=mode;member.uid=member.gid=member.mtime=0
                if data is None:member.type=tarfile.DIRTYPE
                elif target is not None:member.type=tarfile.SYMTYPE;member.linkname=target
                else:member.size=len(data)
                tar.addfile(member,io.BytesIO(data) if data is not None and target is None else None)
        if archive.stat().st_size>LIMIT:raise ValueError('expanded archive exceeds bound')
        data=subprocess.run(['zstd','-q','-c','--zstd=wlog=20',str(archive)],check=True,stdout=subprocess.PIPE).stdout
        if len(data)>LIMIT:raise ValueError('compressed archive exceeds bound')
        # Sign before publishing either output, so invalid signing material never
        # produces an apparently complete unsigned package.
        sig=Path(temporary)/'signature';sign(key,keyid,b'RPK-PACKAGE-v1\n',data,sig)
        output.write_bytes(data);Path(str(output)+'.sig').write_bytes(sig.read_bytes())

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for option in ('root','metadata','output','key','key-id'):p.add_argument('--'+option,required=True)
    a=p.parse_args()
    try:build(a.root,a.metadata,a.output,a.key,a.key_id)
    except (ValueError,OSError,subprocess.CalledProcessError) as error:p.exit(1,'package: '+str(error)+'\n')
