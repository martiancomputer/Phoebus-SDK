#!/usr/bin/env python3
"""Fault-inject the real shutdown script using private fixtures and command stubs.
No host process is signalled, no real mounts/devices are touched.
"""
from pathlib import Path
import json,os,subprocess,tempfile
sdk=Path(__file__).resolve().parents[1]
for failure in ('','package','handoff','wait','engine-busy','unmount','detach'):
 with tempfile.TemporaryDirectory() as d:
  root=Path(d); log=root/'events'; stub=root/'stub'
  stub.write_text('''#!/usr/bin/env python3
import os,pathlib,sys,json
root=pathlib.Path(os.environ['FIXTURE']);mode=os.environ['FAIL_POINT'];op=sys.argv[1];a=sys.argv[2:]
with (root/'events').open('a') as f:f.write(json.dumps([op]+a)+'\\n')
if op=='mapper':
 assert a==['pin'];sys.exit(1 if mode=='handoff' else 0)
if op=='busybox':
 if a[0]=='flock':sys.exit(1 if mode=='package' else 0)
 if a[0]=='fuser':sys.exit(1)
 if a[0] in ('reboot','halt','poweroff'):
  assert a[1:]==['-f'];sys.exit(0)
 raise SystemExit(90)
if op=='s6-svwait':
 assert a[0]=='-D'
 if mode=='wait':sys.exit(1)
if op=='umount' and mode=='unmount':sys.exit(1)
if op=='ubidetach':
 assert a==['-d','3','/dev/ubi_ctrl']
 if mode=='detach':sys.exit(1)
 (root/'sys/class/ubi/ubi3/mtd_num').unlink()
''');stub.chmod(0o700)
  for path in ('run/service/mgmtd/supervise','run/service/dnsmasq/supervise','run/service/adguard/supervise','run/service/power-control/supervise','run/service/getty-console/supervise','run/power/active','run/rpk','proc','etc','data','sys/class/ubi/ubi3','sys/class/mtd/mtd7'):(root/path).mkdir(parents=True,exist_ok=True)
  for svc in ('mgmtd','dnsmasq','adguard','power-control','getty-console'):os.mkfifo(root/f'run/service/{svc}/supervise/control')
  (root/'run/power/action').write_text('reboot\n');(root/'run/rpk/lock').touch();(root/'etc/persistent-config-required').touch()
  (root/'proc/uptime').write_text('45.50 100.0\n');(root/'sys/class/ubi/ubi3/mtd_num').write_text('7\n');(root/'sys/class/mtd/mtd7/name').write_text('system\n')
  (root/'proc/mounts').write_text(''.join(f'ubi3:rootdata {root}{m} ubifs rw 0 0\n' for m in ('/data','/etc','/etc/dropbear','/run/rpk','/home')))
  if failure=='engine-busy':
   with (root/'proc/mounts').open('a') as f:f.write(f'/dev/loop1 {root}/run/adguard-engine squashfs ro 0 0\n')
  s=(sdk/'rootfs/usr/libexec/power-down').read_text()
  s=s.replace('[ -x /rescue/system-map ]','[ -x '+str(stub)+' ]').replace('/rescue/system-map pin',str(stub)+' mapper pin')
  # Replace only operations whose side effects must stay inside the fixture.
  s=s.replace('/usr/libexec/boot-mark',str(stub)+' mark').replace('/bin/s6-svc',str(stub)+' s6-svc').replace('/bin/s6-svwait',str(stub)+' s6-svwait').replace('/bin/busybox',str(stub)+' busybox')
  s=s.replace('umount "',str(stub)+' umount "').replace('umount /data',str(stub)+' umount /data').replace(' ubidetach ', ' '+str(stub)+' ubidetach ')
  for path in ('/run','/proc','/sys','/etc','/data'):s=s.replace(path,str(root)+path)
  # The final syscall is mocked, so host sync would be irrelevant and noisy.
  s=s.replace('\n sync\n','\n :\n')
  script=root/'script';script.write_text(s)
  r=subprocess.run(['sh',str(script)],env={**os.environ,'FIXTURE':str(root),'FAIL_POINT':failure},stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  events=[json.loads(l) for l in log.read_text().splitlines()]
  reset=any(e[:2]==['busybox','reboot'] for e in events)
  detach=any(e[0]=='ubidetach' for e in events)
  assert (r.returncode==0)==(failure==''),(failure,r.stderr,events)
  assert reset==(failure==''),(failure,events)
  if failure in ('package','handoff','wait','engine-busy','unmount'):assert not detach,(failure,events)
  if failure=='handoff':assert not any(e[0]=='s6-svc' for e in events)
  if not failure:
   assert events.index(['mapper','pin']) < next(i for i,e in enumerate(events) if e[0]=='s6-svc')
   unmounts=[e[1] for e in events if e[0]=='umount'];assert unmounts[-1]==str(root/'data');assert unmounts.index(str(root/'etc/dropbear'))<unmounts.index(str(root/'etc'))
  assert not (root/'run/power/active').exists()
print('PASS clean shutdown: nonzero UBI ID, bind ordering, package/wait/unmount/detach failures never reset unsafely')
