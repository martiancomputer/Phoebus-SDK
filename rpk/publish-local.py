#!/usr/bin/env python3
"""Publish a validated immutable release using the deployed RPK-SNAPSHOT-1 protocol.

Validation is performed with the actual host RPK in a private RAM namespace.
The unsigned latest file is discovery information. Clients are configured with
an immutable release URL and authenticate its snapshot/signature themselves.
"""
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time

HERE=Path(__file__).resolve().parent

def sync_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def atomic_file(path,body):
    fd,temp=tempfile.mkstemp(prefix='.incoming-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(body);stream.flush();os.fsync(stream.fileno())
        os.chmod(temp,0o644);os.replace(temp,path);sync_directory(path.parent)
    finally:
        if os.path.exists(temp):os.unlink(temp)

def blob(objects,source,suffix):
    body=source.read_bytes();digest=hashlib.sha256(body).hexdigest();dest=objects/(digest+suffix)
    if dest.exists():
        if dest.is_symlink() or dest.read_bytes()!=body:raise ValueError('immutable object mismatch')
    else:atomic_file(dest,body)
    return dest

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--public-root',type=Path,required=True)
    parser.add_argument('--trust-dir',type=Path,required=True)
    parser.add_argument('--signing-key',type=Path,required=True)
    parser.add_argument('--key-id',default='repository')
    parser.add_argument('--channel',choices=['stable','testing','debug'],default='testing')
    parser.add_argument('--rpk',type=Path,default=HERE/'out/host/rpk')
    parser.add_argument('archives',type=Path,nargs='+')
    args=parser.parse_args()
    root=args.public_root.resolve();key=args.signing_key.resolve()
    if key.is_relative_to(root):raise ValueError('signing keys must be outside the public root')
    archives=[p.resolve() for p in args.archives]
    if not 1<=len(archives)<=64:raise ValueError('deployed client release bound is 64 packages')
    # Freeze archive/signature pairs privately before authentication so a
    # concurrently replaced build artifact cannot change after validation.
    incoming=tempfile.TemporaryDirectory(prefix='rpk-publish-')
    frozen=[]
    for number,archive in enumerate(archives):
        destination=Path(incoming.name)/(str(number)+'.pkg.tar.zst')
        for source,target,limit in [(archive,destination,24*1024*1024),(Path(str(archive)+'.sig'),Path(str(destination)+'.sig'),256)]:
            fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as stream:
                info=os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or not 0<info.st_size<=limit:raise ValueError('invalid bounded artifact')
                body=stream.read(limit+1)
                if len(body)!=info.st_size:raise ValueError('artifact changed while being ingested')
                target.write_bytes(body)
        frozen.append(destination)
    archives=frozen

    # Run authenticated archive/ABI/MTREE/dependency checks before publication.
    command='''set -eu
mount --make-rprivate /
mount -t tmpfs tmpfs /etc
mount -t tmpfs tmpfs /run
mkdir /etc/rpk
trust=$1
binary=$2
shift 2
for file in root.pub authorization authorization.sig abi; do cp "$trust/$file" /etc/rpk/; done
"$binary" -U --preview "$@"
'''
    subprocess.run(['unshare','-Urm','sh','-ec',command,'rpk-validator',str(args.trust_dir.resolve()),str(args.rpk.resolve()),*map(str,archives)],check=True)
    root.mkdir(parents=True,exist_ok=True)
    with (root/'.publisher.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        objects=root/'objects';objects.mkdir(exist_ok=True)
        channel=root/args.channel;channel.mkdir(exist_ok=True)
        releases=channel/'releases';releases.mkdir(exist_ok=True)
        sequence=1+max([int(p.name.split('-',1)[0]) for p in root.glob('*/releases/*') if p.is_dir() and p.name.split('-',1)[0].isdigit()] or [0])
        with tempfile.TemporaryDirectory(prefix='.incoming-',dir=releases) as temporary:
            stage=Path(temporary)
            for archive in archives:
                package=blob(objects,archive,'.pkg.tar.zst')
                signature=blob(objects,Path(str(archive)+'.sig'),'.sig')
                os.link(package,stage/package.name)
                os.link(signature,stage/(package.name+'.sig'))
            subprocess.run(['python3',str(HERE/'repository-index.py'),'--sequence',str(sequence),'--expires',str(int(time.time())+90*86400),'--key',str(key),'--key-id',args.key_id,'--output',str(stage),*map(str,sorted(stage.glob('*.pkg.tar.zst')))],check=True)
            for file in stage.iterdir():
                with file.open('rb') as stream:os.fsync(stream.fileno())
            sync_directory(stage)
            digest=hashlib.sha256((stage/'snapshot').read_bytes()).hexdigest()
            name=f'{sequence}-{digest}';final=releases/name
            # Preserve all previous releases and publish complete immutable directory.
            os.rename(stage,final);sync_directory(releases)
            release=f'{args.channel}/releases/{name}'
            atomic_file(channel/'latest',(release+'\n').encode())
            result={'channel':args.channel,'sequence':sequence,'release':release,'snapshot_sha256':digest,'packages':len(archives)}
            print(json.dumps(result,sort_keys=True))

if __name__=='__main__':main()
