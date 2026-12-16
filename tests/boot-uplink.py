#!/usr/bin/env python3
"""Exercise the actual phased-boot shell control flow using inert fixed-path stubs."""
from pathlib import Path
import os,subprocess,tempfile
sdk=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as directory:
 root=Path(directory);log=root/'calls'
 for d in ['etc/s6/scripts','run/router-mgmt','usr/sbin','bin']:(root/d).mkdir(parents=True,exist_ok=True)
 (root/'etc/persistent-config-required').touch()
 for name in ['mgmtd','config-store']:
  p=root/'usr/sbin'/name;p.write_text('#!/bin/sh\necho '+name+' "$@" >> "$BOOT_CALLS"\nif [ "${FAIL_PREP:-}" = 1 ] && [ "$1" = --prepare-radios ]; then exit 6; fi\nif [ "${FAIL_RESTORE:-}" = 1 ] && [ "$1" = --restore-config ]; then exit 7; fi\n');p.chmod(0o755)
 p=root/'bin/s6-rc';p.write_text('#!/bin/sh\nfor last; do :; done\necho s6 "$*" >> "$BOOT_CALLS"\n');p.chmod(0o755)
 (root/'etc/s6/scripts/wan-boot-guard').write_text('echo guard >> "$BOOT_CALLS"\n')
 marker=root/'marker';marker.write_text('#!/bin/sh\n:\n');marker.chmod(0o755)
 script=(sdk/'rootfs/etc/s6/scripts/restore-confirmed').read_text()
 script=script.replace('/usr/libexec/boot-mark',str(marker))
 script=script.replace('/usr/libexec/wan-exec',str(root/'bin/wan-exec'))
 for name in ('wan-exec','timeout'):
  stub=root/'bin'/name
  stub.write_text('#!/bin/sh\necho "${0##*/} $*" >> "$BOOT_CALLS"\n[ "${FAIL_GATE:-}" != "${0##*/}" ]\n')
  stub.chmod(0o755)
 for prefix in ['/etc/','/run/','/usr/sbin/']:script=script.replace(prefix,str(root)+prefix)
 path=root/'restore';path.write_text(script)
 subprocess.run(['sh',str(path)],env=dict(os.environ,BOOT_CALLS=str(log),PATH=str(root/'bin')+os.pathsep+os.environ['PATH']),check=True)
 calls=log.read_text().splitlines()
 phases=[line.split(' change ',1)[-1] if line.startswith('s6 ') else line for line in calls]
 assert phases.count('mgmtd --prepare-radios')==1
 assert phases.index('mgmtd --restore-uplink') < phases.index('mgmtd --prepare-radios') < phases.index('mgmtd --restore-config --radios-prepared')
 phases.remove('mgmtd --prepare-radios')
 assert phases==['syslogd klogd','network','mgmtd --restore-uplink','guard','wan ethernet logging','config-store --start-uplink','nat','mgmtd --restore-config --radios-prepared','config-store --forwarding-ready','mgmtd --network-ready','config-store --wan-dhcp','wan-exec --wait-ready dhcp','timeout 3 nslookup -type=A example.com 127.0.0.1'],phases
 assert (root/'run/router-mgmt/config-restored').is_file()
 assert not (root/'run/router-mgmt/boot-replay').exists()
 for failure in ('wan-exec','timeout'):
  log.unlink()
  subprocess.run(['sh',str(path)],env=dict(os.environ,BOOT_CALLS=str(log),PATH=str(root/'bin')+os.pathsep+os.environ['PATH'],FAIL_GATE=failure),check=True)
  assert ('timeout 3 nslookup' in log.read_text())==(failure=='timeout')
  assert (root/'run/router-mgmt/config-restored').is_file()
 # An unsuccessful early probe must revalidate synchronously, never
 # authorize the use of a partial candidate.
 log.unlink()
 subprocess.run(['sh',str(path)],env=dict(os.environ,BOOT_CALLS=str(log),PATH=str(root/'bin')+os.pathsep+os.environ['PATH'],FAIL_PREP='1'),check=True)
 assert 'mgmtd --restore-config' in log.read_text().splitlines()
 assert '--radios-prepared' not in log.read_text()
 # Later policy failure must retain the forwarding barrier and report its phase.
 (root/'run/router-mgmt/config-restored').unlink()
 log.unlink()
 failed=subprocess.run(['sh',str(path)],env=dict(os.environ,BOOT_CALLS=str(log),FAIL_RESTORE='1',PATH=str(root/'bin')+os.pathsep+os.environ['PATH']),capture_output=True,text=True)
 assert failed.returncode==7,(failed.returncode,failed.stderr)
 assert 'confirmed policy replay failed (status 7)' in failed.stderr
 assert (root/'run/router-mgmt/boot-replay').exists()
 assert not (root/'run/router-mgmt/config-restored').exists()
 calls=log.read_text()
 assert '--forwarding-ready' not in calls and '--network-ready' not in calls

print('PASS: early DHCP; base NAT before confirmed policy; forwarding and Tailscale released last')

# Check every standard BSS activation path, including the direct s6 services.
s6=sdk/'rootfs/etc/s6'
bootstrap=(s6/'sv/rc-bootstrap/run').read_text()
assert bootstrap.index('/etc/s6/scripts/restore-confirmed') < bootstrap.index('change ok-all') < bootstrap.index('--start-services')
assert {'hostapd','hostapd-2g'} <= set((s6/'source/ok-all/contents').read_text().split())
assert all((s6/'sv'/name/'down').exists() for name in ('hostapd-guest2','hostapd-guest5','hostapd-iot2','hostapd-iot5'))
with tempfile.TemporaryDirectory() as tmp:
 root=Path(tmp)
 hook=root/'wan'
 hook.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
 hook.chmod(0o700)
 options=root/'ppp.options'
 run=(s6/'sv/ppp-wan/run').read_text().replace('/usr/libexec/wan-exec',str(hook)).replace('/etc/ppp-ui.options',str(options))
 for dev in ('wan-test','wan-ui',''):
  options.write_text('plugin pppoe.so\nnic-'+dev+'\nnodetach\n')
  r=subprocess.run(['sh','-s'],input=run,text=True,capture_output=True)
  if dev:
   assert r.returncode==0 and r.stdout.splitlines()[:4]==['--interface',dev,'--','/usr/sbin/pppd']
  else:
   assert r.returncode!=0 and not r.stdout
print('PASS AP release order, guest/IoT startup and PPPoE physical or VLAN parent')
