#!/usr/bin/env python3
"""Run the real boot launcher against mocked s6/management commands."""
from pathlib import Path
import os,subprocess,tempfile
sdk=Path(__file__).resolve().parents[1]
for phase in ('no_guard','no_uplink','ready','s6_failure'):
 with tempfile.TemporaryDirectory() as d:
  p=Path(d);(p/'run/router-mgmt/mgmtd').mkdir(parents=True);(p/'bin').mkdir()
  guard=p/'run/router-mgmt/boot-replay';uplink=p/'run/router-mgmt/mgmtd/uplink-restored'
  if phase!='no_guard':guard.touch()
  if phase not in ('no_guard','no_uplink'):uplink.touch()
  stub=p/'stub';stub.write_text('''#!/bin/sh
printf '%s\\n' "$*" >> "$EVENTS"
case "$1:$FAIL" in s6:s6_failure|config:config_failure) exit 1 ;; esac
''');stub.chmod(0o700)
  s6=p/'bin/s6-rc';s6.write_text('#!/bin/sh\nexec '+str(stub)+' s6 "$@"\n');s6.chmod(0o700)
  s=(sdk/'rootfs/etc/s6/scripts/boot-local-services').read_text().replace('/run/router-mgmt',str(p/'run/router-mgmt')).replace('/usr/libexec/boot-mark',str(stub)+' marker').replace('/usr/sbin/config-store',str(stub)+' config')
  script=p/'script';script.write_text(s);events=p/'events'
  r=subprocess.run(['sh',str(script)],env={**os.environ,'PATH':str(p/'bin')+':'+os.environ['PATH'],'EVENTS':str(events),'FAIL':phase},capture_output=True)
  assert (r.returncode==0)==(phase=='ready'),(phase,r.stderr)
  lines=events.read_text().splitlines() if events.exists() else []
  if phase in ('no_guard','no_uplink'):assert not lines
  else:
   assert not any('hostapd' in line or '--start-services' in line for line in lines)
   assert guard.exists() and uplink.exists()
   assert not any('--forwarding-ready' in line for line in lines)
   assert not any('--network-ready' in line for line in lines)
   assert any(line.startswith('s6 ') and 'udhcpd dnsmasq dropbear' in line for line in lines)
print('PASS LAN SSH recovery starts before optional replay; local startup requires boot guards, starts independent services, preserves forwarding barrier and propagates failures')
