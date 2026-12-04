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
  p=root/'usr/sbin'/name;p.write_text('#!/bin/sh\necho '+name+' "$@" >> "$BOOT_CALLS"\n');p.chmod(0o755)
 p=root/'bin/s6-rc';p.write_text('#!/bin/sh\nfor last; do :; done\necho s6 "$last" >> "$BOOT_CALLS"\n');p.chmod(0o755)
 (root/'etc/s6/scripts/wan-boot-guard').write_text('echo guard >> "$BOOT_CALLS"\n')
 script=(sdk/'rootfs/etc/s6/scripts/restore-confirmed').read_text()
 for prefix in ['/etc/','/run/','/usr/sbin/']:script=script.replace(prefix,str(root)+prefix)
 path=root/'restore';path.write_text(script)
 subprocess.run(['sh',str(path)],env=dict(os.environ,BOOT_CALLS=str(log),PATH=str(root/'bin')+os.pathsep+os.environ['PATH']),check=True)
 calls=log.read_text().splitlines()
 assert calls==['s6 ethernet','mgmtd --restore-uplink','guard','s6 wan','config-store --start-uplink','s6 nat','mgmtd --restore-config','config-store --forwarding-ready','mgmtd --network-ready'],calls
 assert (root/'run/router-mgmt/config-restored').is_file()
 assert not (root/'run/router-mgmt/boot-replay').exists()
print('PASS: early DHCP; base NAT before confirmed policy; forwarding and Tailscale released last')
