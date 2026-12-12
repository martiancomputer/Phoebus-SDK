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
  p=root/'usr/sbin'/name;p.write_text('#!/bin/sh\necho '+name+' "$@" >> "$BOOT_CALLS"\nif [ "${FAIL_RESTORE:-}" = 1 ] && [ "$*" = --restore-config ]; then exit 7; fi\n');p.chmod(0o755)
 p=root/'bin/s6-rc';p.write_text('#!/bin/sh\nfor last; do :; done\necho s6 "$*" >> "$BOOT_CALLS"\n');p.chmod(0o755)
 (root/'etc/s6/scripts/wan-boot-guard').write_text('echo guard >> "$BOOT_CALLS"\n')
 marker=root/'marker';marker.write_text('#!/bin/sh\n:\n');marker.chmod(0o755)
 script=(sdk/'rootfs/etc/s6/scripts/restore-confirmed').read_text()
 script=script.replace('/usr/libexec/boot-mark',str(marker))
 for prefix in ['/etc/','/run/','/usr/sbin/']:script=script.replace(prefix,str(root)+prefix)
 path=root/'restore';path.write_text(script)
 subprocess.run(['sh',str(path)],env=dict(os.environ,BOOT_CALLS=str(log),PATH=str(root/'bin')+os.pathsep+os.environ['PATH']),check=True)
 calls=log.read_text().splitlines()
 phases=[line.split(' change ',1)[-1] if line.startswith('s6 ') else line for line in calls]
 assert phases==['syslogd klogd','network','mgmtd --restore-uplink','guard','wan ethernet','logging','config-store --start-uplink','nat','mgmtd --restore-config','config-store --forwarding-ready','mgmtd --network-ready'],phases
 assert (root/'run/router-mgmt/config-restored').is_file()
 assert not (root/'run/router-mgmt/boot-replay').exists()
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
