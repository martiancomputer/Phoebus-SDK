#!/usr/bin/env python3
"""Disposable filesystems only; never touches target storage or credentials."""
from pathlib import Path
import os, shutil, subprocess, tempfile
sdk=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as t:
 p=Path(t); helper=p/'tree'; parser=p/'ssh'
 subprocess.run(['cc','-Wall','-Wextra','-Werror','-fsanitize=undefined','-g',str(sdk/'rootfs/persistent-tree.c'),'-o',str(helper)],check=True)
 source=(sdk/'rootfs/ssh-config.c').read_text().replace('s.st_uid||','s.st_uid!=geteuid()||').replace('argc!=3||geteuid()','argc!=3')
 source=source.replace('int main(', 'static struct passwd *fixture_user(const char *n) { (void)n; static struct passwd p; p.pw_uid=geteuid(); p.pw_gid=getegid(); return &p; }\nint main(').replace('getpwnam(argv[2])','fixture_user(argv[2])').replace('"/home/admin"','"'+str(p/'home')+'"')
 (p/'ssh.c').write_text(source)
 subprocess.run(['cc','-Wall','-Wextra','-Werror','-fsanitize=undefined',str(p/'ssh.c'),'-o',str(parser)],check=True)
 for n in ('new','old','active','next'):(p/n).mkdir()
 def file(d,n,text):
  f=p/d/n;f.parent.mkdir(parents=True,exist_ok=True);f.write_text(text);return f
 for d in ('new','old','active'):
  file(d,'unchanged','same');file(d,'upgrade','old');file(d,'edit','old');file(d,'removed','old');file(d,'deleted','old')
 (p/'new/upgrade').write_text('new');(p/'new/edit').write_text('new');(p/'active/edit').write_text('admin')
 (p/'new/removed').unlink();(p/'active/deleted').unlink()
 file('new','added','new')
 r=subprocess.run([str(helper),'merge',str(p/'new'),str(p/'old'),str(p/'active'),str(p/'next')])
 assert r.returncode==3
 assert (p/'active/upgrade').read_text()=='new' and (p/'active/edit').read_text()=='admin'
 assert not (p/'active/deleted').exists() and not (p/'active/removed').exists()
 assert (p/'active/added').read_text()=='new'
 assert (p/'next/unchanged').stat().st_ino==(p/'old/unchanged').stat().st_ino
 assert (p/'active/unchanged').stat().st_ino!=(p/'next/unchanged').stat().st_ino
 (p/'active/unchanged').write_text('CLI edit')
 assert (p/'next/unchanged').read_text()=='same'
 # Symlinked directories cannot redirect a privileged merge.
 shutil.rmtree(p/'next');(p/'next').mkdir();(p/'new/sub').mkdir();(p/'active/sub').symlink_to(p/'old',target_is_directory=True)
 assert subprocess.run([str(helper),'merge',str(p/'new'),str(p/'old'),str(p/'active'),str(p/'next')]).returncode==3
 conf=p/'server';good='port=20001\npassword_auth=yes\nroot_login=key-only\nlan_interface=br0\n'
 conf.write_text(good);conf.chmod(0o600)
 def check(text,code):
  conf.write_text(text)
  assert subprocess.run([str(parser),'--check',str(conf)]).returncode==code
 check(good,0)
 for bad in ('port=0','port=65536','port=2230','port=22;id','port=+22','unknown=yes','root_login=maybe','lan_interface=br0;id'):
  text=good.replace('port=20001',bad) if bad.startswith('port=') else good+'\n'+bad+'\n'
  # strtoul accepts a leading +; explicitly disallow it in production parser.
  check(text,1)
 check(good+'port=22\n',1)
 conf.chmod(0o644);assert subprocess.run([str(parser),'--check',str(conf)]).returncode==1
 conf.unlink();conf.symlink_to(p/'new/added');assert subprocess.run([str(parser),'--check',str(conf)]).returncode==1
 # Ownership correction uses descriptor-relative NOFOLLOW operations.
 home=p/'home';home.mkdir();outside=p/'outside';outside.mkdir()
 (home/'.ssh').symlink_to(outside,target_is_directory=True)
 assert subprocess.run([str(parser),'--permissions','admin']).returncode==1
 (home/'.ssh').unlink();(home/'.ssh').mkdir()
 key=outside/'key';key.write_text('fixture');key.chmod(0o644)
 (home/'.ssh/authorized_keys').symlink_to(key)
 assert subprocess.run([str(parser),'--permissions','admin']).returncode==1
 assert key.stat().st_mode&0o777==0o644
 (home/'.ssh/authorized_keys').unlink();(home/'.ssh/authorized_keys').write_text('fixture')
 assert subprocess.run([str(parser),'--permissions','admin']).returncode==0
 assert (home/'.ssh/authorized_keys').stat().st_mode&0o777==0o600
print('PASS defaults three-way merge, deletions, conflicts, symlinks, SSH schema, bounds, permissions and injection rejection')
