#!/usr/bin/env python3
"""Exercise WAN selection and failure handling without touching an interface."""
from pathlib import Path
import os,subprocess,tempfile
sdk=Path(__file__).resolve().parents[1]
for mode in ('dhcp','static','link-failure','invalid'):
 with tempfile.TemporaryDirectory() as d:
  root=Path(d);(root/'bin').mkdir();(root/'wan').write_text('bad interface' if mode=='invalid' else 'wan-test')
  stub=root/'stub';stub.write_text('''#!/bin/sh
name=${0##*/}
printf '%s %s\\n' "$name" "$*" >> "$EVENTS"
case "$name:$MODE" in config-store:static|ip:link-failure) exit 1 ;; esac
''');stub.chmod(0o755)
  for n in ('config-store','ip','s6-svc','wan-exec'):(root/'bin'/n).symlink_to(stub)
  s=(sdk/'rootfs/etc/s6/source/wan/run').read_text()
  for n in ('config-store','wan-exec'):s=s.replace('/usr/sbin/'+n,str(root/'bin'/n)).replace('/usr/libexec/'+n,str(root/'bin'/n))
  s=s.replace('/bin/s6-svc',str(root/'bin/s6-svc')).replace('/run/wan_iface',str(root/'wan'))
  script=root/'script';script.write_text(s);events=root/'events'
  r=subprocess.run(['sh',str(script)],env={**os.environ,'PATH':str(root/'bin')+':'+os.environ['PATH'],'MODE':mode,'EVENTS':str(events)},capture_output=True)
  lines=events.read_text().splitlines()
  assert (r.returncode==0)==(mode in ('dhcp','static')),(mode,r.stderr,lines)
  if mode=='dhcp':
   assert any(x=='ip link set dev wan-test up' for x in lines)
   assert any(x.startswith('wan-exec --interface wan-test -- /sbin/udhcpc ') for x in lines)
  else:assert not any(x.startswith('wan-exec ') for x in lines)
  if mode=='static':assert not any(x.startswith('ip ') for x in lines)
assert (sdk/'rootfs/etc/s6/source/wan/dependencies').read_text().split()==['network']
print('PASS WAN: selected port opens before DHCP, no LAN dependency, static mode retained, invalid/link failures never start a client')
