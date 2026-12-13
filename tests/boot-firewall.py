#!/usr/bin/env python3
"""Exercise actual boot firewall scripts with inert commands and capture restores.
Captured payloads can additionally be syntax-checked with target --test; this
fixture never invokes the host firewall or changes a real forwarding sysctl.
"""
from pathlib import Path
import os, subprocess, tempfile, json
sdk=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as d:
 root=Path(d);(root/'bin').mkdir();(root/'run').mkdir()
 (root/'run/wan_iface').write_text('eth-test') # Management writes a valid final line without a newline.
 (root/'sys/net/ipv4').mkdir(parents=True)
 (root/'sys/net/ipv6/conf/all').mkdir(parents=True)
 for key in ('ip_forward','conf/all/accept_redirects','conf/all/accept_source_route'):
  p=root/'sys/net/ipv4'/key;p.parent.mkdir(parents=True,exist_ok=True);p.write_text('0\n')
 (root/'sys/net/ipv6/conf/all/forwarding').write_text('0\n')
 (root/'replay').touch()
 stub=root/'stub';stub.write_text('''#!/usr/bin/env python3
import sys,os,json,pathlib
root=pathlib.Path(os.environ['FIXTURE']);name=pathlib.Path(sys.argv[0]).name
a=sys.argv[1:];body=sys.stdin.read() if name.endswith('-restore') else ''
with (root/'events').open('a') as f:f.write(json.dumps([name,a,body])+'\\n')
if name.endswith('-restore') and os.environ.get('FAIL')==name:sys.exit(1)
if '-C' in a:sys.exit(0 if os.environ.get('EXISTS')=='1' else 1)
''');stub.chmod(0o755)
 for tool in ('iptables','ip6tables','iptables-restore','ip6tables-restore'):(root/'bin'/tool).symlink_to(stub)
 ssh=root/'ssh';ssh.write_text('#!/bin/sh\necho \'["ssh",[],""]\' >> "$FIXTURE/events"\n');ssh.chmod(0o755)
 common=root/'lock';common.write_text(':\n')
 env=dict(os.environ,PATH=str(root/'bin')+':'+os.environ['PATH'],FIXTURE=str(root),PHOEBUS_FIREWALL_COMMON=str(common),PHOEBUS_SSH_POLICY=str(ssh),PHOEBUS_SYSCTL_ROOT=str(root/'sys'))
 def run(name,**extra):
  s=(sdk/'rootfs/etc/s6/scripts'/name).read_text().replace('/run/wan_iface',str(root/'run/wan_iface')).replace('/run/router-mgmt/boot-replay',str(root/'replay'))
  p=root/'script';p.write_text(s);(root/'events').write_text('')
  r=subprocess.run(['sh',str(p)],env={**env,**extra},capture_output=True)
  return r,[json.loads(x) for x in (root/'events').read_text().splitlines()]
 for exists in ('0','1'):
  r,events=run('wan-boot-guard',EXISTS=exists);assert r.returncode==0,r.stderr
  restores=[e for e in events if e[0].endswith('-restore')];assert len(restores)==2
  for name,args,body in restores:
   assert '--noflush' in args and ':FORWARD DROP ' in body and '-A WAN_BOOT -j DROP' in body
   assert ('-I INPUT 1 -i eth-test -j WAN_BOOT' in body)==(exists=='0')
   assert ('--sport 67 --dport 68' in body)==(name=='iptables-restore')
   assert ('-p ipv6-icmp' in body)==(name=='ip6tables-restore')
  if exists=='0':
   for i,e in enumerate(restores):(root/f'guard{i}.rules').write_text(e[2])
 r,events=run('wan-boot-guard',FAIL='iptables-restore');assert r.returncode!=0
 assert not any(e[0]=='ip6tables-restore' for e in events)
 r,events=run('nat-up');assert r.returncode==0,r.stderr
 restores=[e for e in events if e[0].endswith('-restore')];assert len(restores)==2
 closed,opened=restores
 assert ':INPUT DROP ' in closed[2] and ':FORWARD DROP ' in closed[2]
 assert [l for l in closed[2].splitlines() if l.startswith('-A INPUT')] == [
  '-A INPUT -i eth-test -p udp --sport 67 --dport 68 -j ACCEPT']
 assert '-A POSTROUTING -o eth-test -j MASQUERADE' in closed[2]
 assert events.index(closed)<next(i for i,e in enumerate(events) if e[0]=='ssh')<events.index(opened)
 assert '--noflush' in opened[1] and '-A INPUT -i br0 -j ACCEPT' in opened[2]
 assert (root/'sys/net/ipv4/ip_forward').read_text()=='0\n'
 assert (root/'sys/net/ipv6/conf/all/forwarding').read_text()=='0\n'
 for i,e in enumerate(restores):(root/f'nat{i}.rules').write_text(e[2])
 r,events=run('nat-up',FAIL='iptables-restore');assert r.returncode!=0
 assert not any(e[0]=='ssh' for e in events)
 # Optional private export for target read-only parser validation.
 if os.environ.get('BOOT_RULES_OUT'):
  out=Path(os.environ['BOOT_RULES_OUT']);out.mkdir(parents=True,exist_ok=True)
  for p in root.glob('*.rules'):(out/p.name).write_bytes(p.read_bytes())
print('PASS boot firewall: batched guard, idempotent jump, DHCPv4/v6, fail-closed ordering and failure propagation')
