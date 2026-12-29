#!/usr/bin/env python3
"""Real firmware verification + fake UBI/sysfs; never opens host flash devices."""
from pathlib import Path
import hashlib,os,struct,subprocess,tempfile,zlib,shutil,fcntl,http.server,threading
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
HERE=Path(__file__).resolve().parents[1]
rootkey=Ed25519PrivateKey.generate(); signer=Ed25519PrivateKey.generate()
def public(k):return k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw).hex()
def signature(key,role,domain,data):return f'RPK-SIG-1 {role} '+key.sign(domain+data).hex()+'\n'
payload=b'kernel-fixture-only'*20000
header=bytearray(struct.pack('>7I4B32s',0x27051956,0,0,len(payload),0x80001000,0x81112000,zlib.crc32(payload),5,5,2,1,b'test'))
struct.pack_into('>I',header,4,zlib.crc32(header));image=bytes(header)+payload
sha=hashlib.sha256(image).hexdigest()
auth=f'RPK-AUTH-1\nsequence 1\nexpires 4102444800\nkey release firmware {public(signer)} active\n'.encode()
def manifest(sequence=1,**changes):
 fields=dict(sequence=str(sequence),expires='4102444800',board='rtl9607cv2',device='0'*64,calibration='1'*64,format='uimage',os_abi='1',libc='glibc-2.41',loader='glibc-2.41-ld.so.1',kernel='7.4.0-test',module_abi='2'*64,sha256=sha,size=str(len(image)))
 fields.update(changes);return ('RPK-FIRMWARE-1\n'+''.join(f'{k} {v}\n' for k,v in fields.items())).encode()
with tempfile.TemporaryDirectory() as tmp:
 base=Path(tmp);exe=base/'test'
 wget=base/'wget'
 wget.write_text('#!/usr/bin/python3\nimport shutil,sys,urllib.request\nwith urllib.request.urlopen(sys.argv[-1],timeout=5) as response:shutil.copyfileobj(response,sys.stdout.buffer)\n');wget.chmod(0o700)
 subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-O1',f'-DRPK_WGET_PATH="{wget}"','-I'+str(HERE),str(HERE/'tests/firmware-platform.c'),str(HERE/'firmware-metadata.c'),str(HERE/'trust.c'),str(HERE/'metadata.c'),str(HERE/'progress.c'),str(HERE/'repository.c'),'-lcrypto','-o',str(exe)],check=True)
 def fixture(name):
  root=base/name;root.mkdir()
  def put(p,data):
   path=root/p;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data if isinstance(data,bytes) else data.encode());path.chmod(0o600)
  for p,v in {'etc/rpk/root.pub':public(rootkey)+'\n','etc/rpk/board':'rtl9607cv2\n','etc/rpk/device':'0'*64+'\n','etc/rpk/calibration':'1'*64+'\n','etc/rpk/abi':'mips mips32 big hard-float-fpxx glibc-2.41 glibc-2.41-ld.so.1 1\n','data/config-v2/schema':'2\n','proc/mounts':'ubi3:rootdata /data ubifs rw 0 0\n','sys/class/ubi/ubi3/mtd_num':'7\n','sys/class/mtd/mtd7/name':'system\n','sys/class/mtd/mtd7/offset':'2097152\n','sys/class/mtd/mtd7/size':'132120576\n','dev/ubi3_0':'old kernel','data/config/confirmed.bin':'configuration sentinel','data/config-v2/etc/shadow':'password sentinel','data/config-v2/home/key':'private key sentinel','data/rootdata-volume':'rootdata untouched','data/xpkg/packages':'package sentinel','data/config-v2/etc/dropbear/host_key':'ssh key sentinel'}.items():put(p,v)
  for p in ('data/rpk/security','run/rpk','data/config','run/rpk-firmware/release-test'):(root/p).mkdir(parents=True,exist_ok=True)
  (root/'run/rpk-firmware').chmod(0o700);(root/'run/rpk-firmware/release-test').chmod(0o700)
  for k,v in {'name':'kernel','type':'static','reserved_ebs':'400','usable_eb_size':'126976','upd_marker':'0','corrupted':'0','dev':'250:1'}.items():put('sys/class/ubi/ubi3_0/'+k,v+'\n')
  for k,v in {'authorization':auth,'authorization.sig':signature(rootkey,'root',b'RPK-AUTH-v1\n',auth),'kernel.img':image}.items():put('run/rpk-firmware/release-test/'+k,v)
  put('run/rpk-firmware/release-test/manifest',manifest());put('run/rpk-firmware/release-test/manifest.sig',signature(signer,'release',b'RPK-FIRMWARE-v1\n',manifest()))
  return root,put
 def run(root,mode='',args=()):return subprocess.run([str(exe),*args],env={**os.environ,'FIXTURE':str(root),'FAIL_POINT':mode},capture_output=True,text=True)
 protected=('data/config/confirmed.bin','data/config-v2/etc/shadow','data/config-v2/home/key','data/rootdata-volume','data/xpkg/packages','data/config-v2/etc/dropbear/host_key')
 cases=['good','bad-mapper','mutate','ioctl','write','fsync','readback','interrupt','bad-sig','bad-sha','bad-crc','board','device','calibration','libc','loader','os_abi','offset','size','volume','mount','schema','pending','symlink','writable','rollback','reuse','lease','recovery','dynamic','capacity','device-node','package-lock','security-lock','config-lock','persistent-lock','hardlink','bad-driver']
 for case in cases:
  root,put=fixture(case);before={p:(root/p).read_bytes() for p in protected}
  body=None
  if case in ('board','device','calibration','libc','loader','os_abi'):body=manifest(**{case:'wrong'})
  if case=='bad-sig':put('run/rpk-firmware/release-test/manifest.sig','RPK-SIG-1 release '+'0'*128+'\n')
  if case=='bad-sha':put('run/rpk-firmware/release-test/kernel.img',image[:-1]+b'X')
  if case=='bad-crc':
   broken=image[:-1]+b'X';put('run/rpk-firmware/release-test/kernel.img',broken);body=manifest(sha256=hashlib.sha256(broken).hexdigest())
  if case=='offset':put('sys/class/mtd/mtd7/offset','1048576\n')
  if case=='size':put('sys/class/mtd/mtd7/size','1\n')
  if case=='volume':put('sys/class/ubi/ubi3_0/name','rootdata\n')
  if case=='mount':put('proc/mounts','ubi0:rootdata /data ubifs rw 0 0\n')
  if case=='schema':put('data/config-v2/schema','1\n')
  if case=='recovery':put('run/service-recovery-mode','recovery\n')
  if case=='dynamic':put('sys/class/ubi/ubi3_0/type','dynamic\n')
  if case=='bad-mapper':put('rescue/system-map','invalid')
  if case=='capacity':put('sys/class/ubi/ubi3_0/reserved_ebs','1\n')
  if case=='pending':put('data/config/pending','pending\n')
  if case=='symlink':
   (root/'run/rpk-firmware/release-test/kernel.img').unlink();(root/'run/rpk-firmware/release-test/kernel.img').symlink_to(root/'dev/ubi3_0')
  if case=='hardlink':os.link(root/'run/rpk-firmware/release-test/kernel.img',root/'other-link')
  if case=='writable':(root/'run/rpk-firmware/release-test/kernel.img').chmod(0o644)
  if case=='rollback':put('data/rpk/security/firmware.accepted',f'2 {sha}\n')
  if case=='reuse':put('data/rpk/security/firmware.accepted','1 '+'f'*64+'\n')
  if body:put('run/rpk-firmware/release-test/manifest',body);put('run/rpk-firmware/release-test/manifest.sig',signature(signer,'release',b'RPK-FIRMWARE-v1\n',body))
  writable=(root/'run/rpk-firmware/release-test/kernel.img').open('r+b') if case=='lease' else None
  held=None
  locks={'package-lock':'run/rpk/lock','security-lock':'data/rpk/security/trust.lock','config-lock':'data/config/lock','persistent-lock':'run/persistent-config.lock'}
  if case in locks:
   held=(root/locks[case]).open('a+b');os.chmod(root/locks[case],0o600);fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
  result=run(root,case)
  if held:held.close()
  if writable:writable.close()
  assert (result.returncode==0)==(case=='good'),(case,result.returncode,result.stdout,result.stderr)
  assert {p:(root/p).read_bytes() for p in protected}==before,case
  journal=root/'data/rpk/security/firmware.journal'
  if case=='bad-mapper':
   assert 'RAM backing' in result.stderr and not journal.exists()
   assert not (root/'data/rpk/security/firmware.accepted').exists()
  if case=='good':assert (root/'dev/ubi3_0').read_bytes()==image;assert journal.read_text().startswith('verified ')
  elif case in ('ioctl','write','fsync','readback','interrupt','mutate'):
   assert journal.read_text().startswith('pending ' if case in ('interrupt','mutate') else 'failed-recovery-required '),(case,journal.read_text())
   status=run(root,args=('status',));assert 'RECOVERY REQUIRED' in status.stdout
   # Explicit retry of identical signed release repairs interrupted static volume.
   put('sys/class/ubi/ubi3_0/upd_marker','1\n');put('sys/class/ubi/ubi3_0/corrupted','1\n')
   retry=run(root);assert retry.returncode==0,(case,retry.stderr)
  else:assert (root/'dev/ubi3_0').read_bytes()==b'old kernel',(case,result.stderr)
 # Exercise the full download command against a real local HTTP server.
 root,put=fixture('download');release=root/'run/rpk-firmware/release-test'
 class Handler(http.server.SimpleHTTPRequestHandler):
  requests=[]
  def __init__(self,*args,**kwargs):super().__init__(*args,directory=str(release),**kwargs)
  def do_GET(self):self.requests.append(self.path);super().do_GET()
  def log_message(self,*args):pass
 server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
 threading.Thread(target=server.serve_forever,daemon=True).start()
 url=f'http://127.0.0.1:{server.server_port}'
 downloaded=run(root,args=('download',url))
 assert downloaded.returncode==0,(downloaded.stdout,downloaded.stderr)
 assert Handler.requests==['/authorization','/authorization.sig','/manifest','/manifest.sig','/kernel.img'],Handler.requests
 assert (root/'dev/ubi3_0').read_bytes()==b'old kernel'
 directories=[p for p in (root/'run/rpk-firmware').iterdir() if p.name!='release-test']
 assert len(directories)==1 and (directories[0]/'kernel.img').read_bytes()==image
 # Authentication must fail before fetching any image bytes.
 Handler.requests.clear();put('run/rpk-firmware/release-test/manifest.sig','RPK-SIG-1 release '+'0'*128+'\n')
 rejected=run(root,args=('download',url));assert rejected.returncode==1
 assert '/kernel.img' not in Handler.requests,Handler.requests
 assert len(list((root/'run/rpk-firmware').iterdir()))==2 # failed stage discarded
 server.shutdown()
print('PASS firmware: signed image, dynamic nonzero UBI/MTD identity, CRC/SHA/target/ABI, rollback, pending config guard, private RAM files, lease, faults/journal/retry and unchanged configuration/keys/packages/rootdata')
