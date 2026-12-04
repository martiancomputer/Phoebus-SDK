#!/usr/bin/env python3
"""Sign a bounded repository snapshot (one version per package name).

Usage: repository-index.py --sequence N --expires UNIX --key PEM --key-id ID
       --output DIRECTORY ARCHIVE.pkg.tar.zst...
Archives and detached package signatures must already be in DIRECTORY.
"""
import argparse
import hashlib
import io
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
from package import LIMIT, parse_metadata, sign

def identity(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>LIMIT:raise ValueError('archive must be a bounded regular file')
    process=subprocess.Popen(['zstd','-q','-d','-c',str(path)],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    try:
        data=process.stdout.read(LIMIT+1)
        if len(data)>LIMIT:raise ValueError('expanded archive exceeds bound')
        if process.wait():raise ValueError('invalid zstd archive')
    finally:
        if process.poll() is None:process.kill();process.wait()
        process.stdout.close()
    found=None; count=0
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as archive:
        for member in archive:
            count+=1
            if count>2048:raise ValueError('archive entry bound exceeded')
            if member.name=='.PKGINFO':
                if found is not None or not member.isreg() or member.size>65536:raise ValueError('invalid or duplicate PKGINFO')
                with archive.extractfile(member) as metadata:found=parse_metadata(metadata.read(65537))[0]
    if found is None:raise ValueError('archive missing PKGINFO')
    return found['pkgname'],found['pkgver']

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sequence',type=int,required=True)
    p.add_argument('--expires',type=int,required=True)
    p.add_argument('--key',required=True)
    p.add_argument('--key-id',required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('archives',nargs='+',type=Path)
    a=p.parse_args()
    try:
        if not 0<a.sequence<2**64 or not 0<a.expires<2**64:raise ValueError('sequence and expires must be positive uint64 values')
        if len(a.archives)>128:raise ValueError('snapshot package bound exceeded')
        entries={}
        for path in a.archives:
            if path.resolve().parent!=a.output.resolve():raise ValueError('archives must reside in output directory')
            if len(path.name)>=128 or not re.fullmatch('[A-Za-z0-9_.+-]+',path.name):raise ValueError('unsafe archive filename')
            signature=Path(str(path)+'.sig')
            if signature.is_symlink() or not signature.is_file() or signature.stat().st_size>256:raise ValueError('missing or oversized package signature')
            name,version=identity(path)
            if name in entries:raise ValueError('one version per package name is required')
            body=path.read_bytes()
            entries[name]='package '+name+' '+version+' '+hashlib.sha256(body).hexdigest()+' '+str(len(body))+' '+path.name+'\n'
        snapshot=('RPK-SNAPSHOT-1\nsequence '+str(a.sequence)+'\nexpires '+str(a.expires)+'\n'+''.join(entries[name] for name in sorted(entries))).encode()
        if len(snapshot)>65536:raise ValueError('snapshot metadata bound exceeded')
        with tempfile.TemporaryDirectory() as temp:
            sig=Path(temp)/'signature';sign(a.key,a.key_id,b'RPK-SNAPSHOT-v1\n',snapshot,sig)
            (a.output/'snapshot').write_bytes(snapshot)
            (a.output/'snapshot.sig').write_bytes(sig.read_bytes())
    except (ValueError,OSError,subprocess.CalledProcessError,tarfile.TarError) as error:p.exit(1,'repository-index: '+str(error)+'\n')
if __name__=='__main__':main()
