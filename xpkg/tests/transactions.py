#!/usr/bin/env python3
"""CLI transaction tests confined to fresh user/mount namespaces and tmpfs."""
import functools
import json
import http.server
import threading
import hashlib
import io
import os
import stat
from pathlib import Path
import subprocess
import sys
import tarfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

binary = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent/'out/host/rpk').resolve()
if os.environ.get('RPK_TRANSACTION_TEST_NAMESPACE') != '1':
    env = dict(os.environ, RPK_TRANSACTION_TEST_NAMESPACE='1')
    result = subprocess.run(['unshare', '-Urm', sys.executable, str(Path(__file__).resolve()), str(binary)], env=env)
    raise SystemExit(result.returncode)
# An explicit namespace identity check prevents accidental host mounts if someone
# sets the marker by hand. uid_map must map only this user to namespace root.
uid_map = Path('/proc/self/uid_map').read_text().split()
assert len(uid_map) == 3 and uid_map[0] == '0' and uid_map[2] == '1', 'not a disposable user namespace'
passwd, group = Path('/etc/passwd').read_bytes(), Path('/etc/group').read_bytes()
subprocess.run(['mount', '--make-rprivate', '/'], check=True)
for target in ('/run', '/tmp', '/etc'):
    subprocess.run(['mount', '-t', 'tmpfs', '-o', 'mode=0755', 'rpk-test', target], check=True)
Path('/etc/passwd').write_bytes(passwd)
Path('/etc/group').write_bytes(group)
Path('/etc/rpk').mkdir()
Path('/run/service').mkdir()
config = Path('/etc/rpk')
root, signing, repository = (Ed25519PrivateKey.generate() for _ in range(3))
def public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
def signature(key, keyid, domain, body, path):
    path.write_text('RPK-SIG-1 '+keyid+' '+key.sign(domain+body).hex()+'\n')
(config/'root.pub').write_text(public(root)+'\n')
auth = ('RPK-AUTH-1\nsequence 1\nexpires 4102444800\nkey package package '+public(signing)+' active\nkey repository repository '+public(repository)+' active\n').encode()
(config/'authorization').write_bytes(auth)
signature(root,'root',b'RPK-AUTH-v1\n',auth,config/'authorization.sig')
(config/'abi').write_text('mips mips32 big hard-float-fpxx glibc /lib/ld.so.1 1\n')

def package(name, payload_path=None, depends=None, version="1.0", files=None, backup=None, signer=None, keyid="package", builder=False, modes=None, directories=None):
    payload_path = payload_path or 'usr/local/bin/'+name
    payload = ('#!/bin/sh\nprintf "%s\\n" '+name+'\n').encode()
    files = files or {payload_path: payload}
    info = ('pkgname = '+name+'\npkgver = '+version+'\npkgdesc = Namespace test\narch = mips\nisa = mips32\nendian = big\nfloat_abi = hard-float-fpxx\nlibc = glibc\nloader = /lib/ld.so.1\nos_abi_min = 1\nos_abi_max = 1\ninstalled_bytes = '+str(sum(map(len, files.values())))+'\nfile_count = '+str(len(files)+len(directories or {}))+'\n'+('depend = '+depends+'\n' if depends else '')+('backup = '+backup+'\n' if backup else '')).encode()
    mtree = ('RPK-MTREE-1\n'+''.join(hashlib.sha256(data).hexdigest()+' '+str(len(data))+' '+path+'\n' for path,data in sorted(files.items()))).encode()
    if builder:
        source=Path('/tmp/build-'+name);source.mkdir()
        for path,data in files.items():
            target=source/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data);target.chmod(0o755)
        (source/'usr/local/bin'/ (name+'-alias')).symlink_to(name)
        metadata=Path('/tmp/'+name+'.PKGINFO');metadata.write_bytes(info)
        private=Path('/tmp/'+name+'.pem')
        private.write_bytes((signer or signing).private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        private.chmod(0o600)
        dest=Path('/tmp')/(name+'-'+version+'.pkg.tar.zst')
        subprocess.run([sys.executable,str(Path(__file__).resolve().parent.parent/'package.py'),'--root',str(source),'--metadata',str(metadata),'--output',str(dest),'--key',str(private),'--key-id',keyid],check=True)
        return str(dest)
    with tarfile.open('/tmp/package.tar','w',format=tarfile.USTAR_FORMAT) as archive:
        for path,mode in (directories or {}).items():
            member=tarfile.TarInfo(path);member.type=tarfile.DIRTYPE;member.mode=mode;member.uid=member.gid=member.mtime=0;archive.addfile(member)
        for path,data,mode in [('.PKGINFO',info,0o644),('.MTREE',mtree,0o644)]+[(path,data,(modes or {}).get(path,0o644 if '/etc/' in path else 0o755)) for path,data in sorted(files.items())]:
            member=tarfile.TarInfo(path)
            member.size,member.mode,member.uid,member.gid,member.mtime=len(data),mode,0,0,0
            archive.addfile(member,io.BytesIO(data))
    dest=Path('/tmp')/(name+'-'+version+'.pkg.tar.zst')
    dest.write_bytes(subprocess.run(['zstd','-q','-c','--zstd=wlog=20','/tmp/package.tar'],check=True,stdout=subprocess.PIPE).stdout)
    signature(signer or signing,keyid,b'RPK-PACKAGE-v1\n',dest.read_bytes(),Path(str(dest)+'.sig'))
    return str(dest)

def cli(*args, ok=True):
    result=subprocess.run([str(binary),*map(str,args)],text=True,capture_output=True,umask=0o077)
    assert (result.returncode == 0) == ok, ' '.join(map(str,args))+'\n'+result.stdout+result.stderr
    return result.stdout

def current():
    return os.readlink('/run/rpk/current') if Path('/run/rpk/current').is_symlink() else None

dep=package('dep')
app=package('app',depends='dep>=1.0',files={
    'usr/local/bin/app':b'#!/bin/sh\nprintf "app\\n"\n',
    'usr/local/share/app/public.txt':b'public package data',
    'usr/local/private/first':b'private first',
    'usr/local/private/second':b'private second'},
    modes={'usr/local/share/app/public.txt':0o644,'usr/local/private/first':0o600,'usr/local/private/second':0o600},
    directories={'usr/local/private':0o700})
cli('-U','--preview',dep,app)
assert current() is None, 'preview activated a generation'
cli('-U',dep,app)
installed=current()
assert installed and 'app 1.0' in cli('-Q') and 'dep 1.0' in cli('-Q')
active_generation=Path('/run/rpk/current').resolve()
assert stat.S_IMODE(active_generation.stat().st_mode)==0o755
for relative in ('tree','services','tree/bin','tree/share','tree/share/app'):
    assert stat.S_IMODE((active_generation/relative).stat().st_mode)==0o755,relative
assert stat.S_IMODE((active_generation/'manifest').stat().st_mode)==0o644
assert stat.S_IMODE((active_generation/'tree/private').stat().st_mode)==0o700
for name in ('first','second'):
    assert stat.S_IMODE((active_generation/'tree/private'/name).stat().st_mode)==0o600
assert (active_generation/'tree/share/app/public.txt').read_bytes()==b'public package data'
# Native activation paths must execute without a privileged extraction umask.
assert subprocess.check_output(['/run/rpk/current/tree/bin/app'])==b'app\n'
assert subprocess.check_output(['/run/rpk/bin/app'])==b'app\n'
assert not list(Path('/run/rpk/generations').glob('.incoming-*'))
assert 'Name: app' in cli('-Qi','app')
assert 'owned by app 1.0' in cli('-Qo','/usr/local/bin/app')
cli('-Qk','app')
cli('-Qk','dep')
# A required installed dependency cannot be removed independently.
cli('-Rns','dep',ok=False)
assert current()==installed
bad=Path('/tmp/tampered.pkg.tar.zst')
bad.write_bytes(Path(app).read_bytes()+b'tampered')
Path(str(bad)+'.sig').write_bytes(Path(app+'.sig').read_bytes())
cli('-U',bad,ok=False)
assert current()==installed
conflict=package('conflict','usr/local/bin/app')
cli('-U',conflict,ok=False)
assert current()==installed
cli('-Rns','--preview','app','dep')
assert current()==installed
cli('-Rns','app','dep')
assert cli('-Q')==''
assert current()!=installed
cli('rollback')
assert current()==installed
assert 'app 1.0' in cli('-Q') and 'dep 1.0' in cli('-Q')
cli('-Qk','app')
# Backup configuration remains mutable while the package store stays immutable.
config_path='usr/local/etc/app.conf'
v1=package('settings',files={config_path:b'default one\n','usr/local/bin/settings':b'#!/bin/sh\nexit 0\n'},backup=config_path)
cli('-U',v1)
projected=Path('/run/rpk/current/tree/etc/app.conf')
assert projected.is_symlink() and projected.read_bytes()==b'default one\n'
projected.write_bytes(b'operator edit\n')
v2=package('settings',version='2.0',files={config_path:b'default two\n','usr/local/bin/settings':b'#!/bin/sh\nexit 0\n'},backup=config_path)
cli('-U',v2)
assert projected.read_bytes()==b'operator edit\n'
assert Path(str(projected)+'.pacnew').read_bytes()==b'default two\n'
cli('-Qk','settings')
cli('-Rns','settings')
saved=list(Path('/run/rpk').rglob('app.conf.pacsave'))
assert saved and saved[0].read_bytes()==b'operator edit\n'
cli('rollback')
assert projected.read_bytes()==b'operator edit\n'
assert Path('/run/rpk/bin/settings').is_file()
# Install through a real HTTP repository using only the runtime URL override.
repo=Path('/tmp/repository');repo.mkdir()
remote=Path(package('remote',builder=True))
# Host authoring tools reject unsupported metadata and unsafe payloads.
builder_script=Path(__file__).resolve().parent.parent/'package.py'
def reject_build(label,relative,data=b'x',link=None,mode=0o644,metadata=None):
    source=Path('/tmp/negative-'+label);source.mkdir()
    target=source/relative;target.parent.mkdir(parents=True,exist_ok=True)
    if link is None:target.write_bytes(data);target.chmod(mode)
    else:target.symlink_to(link)
    info=Path('/tmp/negative-'+label+'.PKGINFO')
    info.write_bytes(metadata or Path('/tmp/remote.PKGINFO').read_bytes())
    dest=Path('/tmp/negative-'+label+'.pkg.tar.zst')
    result=subprocess.run([sys.executable,str(builder_script),'--root',str(source),'--metadata',str(info),'--output',str(dest),'--key','/tmp/remote.pem','--key-id','package'],capture_output=True)
    assert result.returncode and not dest.exists(), label+' was unexpectedly packaged'
reject_build('outside','etc/escape')
reject_build('symlink','usr/local/bin/escape',link='../../../../etc/passwd')
reject_build('setuid','usr/local/bin/privileged',mode=0o4755)
reject_build('metadata','usr/local/bin/demo',metadata=Path('/tmp/remote.PKGINFO').read_bytes()+b'install = arbitrary-hook\n')
entries=[]
for name,version,archive in sorted([('remote','1.0',remote),('app','1.0',Path(app)),('dep','1.0',Path(dep)),('settings','2.0',Path(v2))]):
    for source in (archive,Path(str(archive)+'.sig')):
        (repo/source.name).write_bytes(source.read_bytes())
    body=archive.read_bytes()
    entries.append('package '+name+' '+version+' '+hashlib.sha256(body).hexdigest()+' '+str(len(body))+' '+archive.name+'\n')
snapshot=('RPK-SNAPSHOT-1\nsequence 1\nexpires 4102444800\n'+''.join(entries)).encode()
(repo/'snapshot').write_bytes(snapshot)
repository_key=Path('/tmp/repository.pem')
repository_key.write_bytes(repository.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
repository_key.chmod(0o600)
subprocess.run([sys.executable,str(Path(__file__).resolve().parent.parent/'repository-index.py'),'--sequence','1','--expires','4102444800','--key',str(repository_key),'--key-id','repository','--output',str(repo),*map(str,sorted(repo.glob('*.pkg.tar.zst')))],check=True)
assert (repo/'snapshot').read_bytes()==snapshot
index_script=Path(__file__).resolve().parent.parent/'repository-index.py'
failed=subprocess.run([sys.executable,str(index_script),'--sequence','2','--expires','4102444800','--key',str(repository_key),'--key-id','repository','--output',str(repo),str(repo/remote.name),str(repo/remote.name)],capture_output=True)
assert failed.returncode and (repo/'snapshot').read_bytes()==snapshot

class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self,*args): pass
server=http.server.ThreadingHTTPServer(('127.0.0.1',0),functools.partial(Quiet,directory=str(repo)))
thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
try:
    (config/'repository.conf').write_text('')
    cli('repo','http://127.0.0.1:'+str(server.server_port))
    cli('-Sy')
    assert 'remote 1.0' in cli('-Ss','remote')
    cli('-S','remote')
    assert 'remote 1.0' in cli('-Q')
    cli('-Qk','remote')
    assert 'owned by remote 1.0' in cli('-Qo','/usr/local/bin/remote-alias')
    assert Path('/run/rpk/bin/remote-alias').read_bytes()==Path('/run/rpk/bin/remote').read_bytes()
finally:
    server.shutdown();server.server_close();thread.join()
# With the HTTP server stopped the local index must still return real packages.
catalog=json.loads(cli('catalog','0'))
assert catalog['sequence']=='1' and any(i['name']=='remote' and i['local']=='1.0' for i in catalog['rows'])
assert json.loads(cli('catalog','192'))['rows']==[]
cli('catalog','invalid',ok=False)
# Rotate the authorized package signer, revoke the former one, reject replay.
rotated=Ed25519PrivateKey.generate()
auth2=('RPK-AUTH-1\nsequence 2\nexpires 4102444800\nkey package package '+public(signing)+' revoked\nkey rotated package '+public(rotated)+' active\nkey repository repository '+public(repository)+' active\n').encode()
Path('/tmp/auth2').write_bytes(auth2)
signature(root,'root',b'RPK-AUTH-v1\n',auth2,Path('/tmp/auth2.sig'))
cli('trust','update','/tmp/auth2','/tmp/auth2.sig')
old=package('old-signer')
cli('-U',old,ok=False)
new=package('new-signer',signer=rotated,keyid='rotated')
cli('-U',new)
cli('trust','update',config/'authorization',config/'authorization.sig',ok=False)
# Firmware authentication calls trust update. It must preserve all package
# material, including cached objects not referenced by current or previous.
orphans=[]
for digit in ('d','e','f'):
    orphan=Path('/run/rpk/store')/(digit*64)
    assert not orphan.exists()
    for i in range(4):
        payload=orphan/'payload'/('file'+str(i))
        payload.parent.mkdir(parents=True,exist_ok=True)
        payload.write_bytes(('orphan-'+digit+'-'+str(i)).encode())
    orphans.append(orphan)
garbage_generation=Path('/run/rpk/generations')/('e'*64)
assert not garbage_generation.exists()
garbage_generation.mkdir();(garbage_generation/'discard').write_text('unreferenced')
def package_tree():
    snapshot={}
    for base in (Path('/run/rpk/store'),Path('/run/rpk/generations')):
        for path in sorted(base.rglob('*')):
            relative=str(path.relative_to('/run/rpk'))
            if path.is_symlink():snapshot[relative]=('symlink',os.readlink(path))
            elif path.is_file():snapshot[relative]=('file',hashlib.sha256(path.read_bytes()).hexdigest())
            else:snapshot[relative]=('directory',)
    for ref in ('current','previous'):
        snapshot[ref]=('symlink',os.readlink('/run/rpk/'+ref))
    return snapshot
before_authorization=package_tree()
cli('trust','update','/tmp/auth2','/tmp/auth2.sig')
assert package_tree()==before_authorization, 'firmware authorization changed package store/generations'
# Invalid authorization is equally forbidden from collecting package objects.
cli('trust','update',config/'authorization',config/'authorization.sig',ok=False)
assert package_tree()==before_authorization
# Ordinary package writer entry retains its existing garbage collection policy.
cli('-U','--preview',new)
assert all(not orphan.exists() for orphan in orphans)
assert not garbage_generation.exists()
cli('-Qk','new-signer')
active=Path('/run/rpk/current').resolve()
manifest=active/'manifest';saved_manifest=manifest.read_bytes()
manifest.write_bytes(saved_manifest+b'# corruption\n')
cli('-Q',ok=False)
manifest.write_bytes(saved_manifest)
(active/'services/unlisted.service').write_text('unverified service')
cli('boot-services',ok=False)
(active/'services/unlisted.service').unlink()
cli('-Qk','new-signer')
print('CLI namespace transactions passed: install, queries, integrity, conflicts, rollback, config backups, HTTP repository, key rotation/revocation/replay, GC')
