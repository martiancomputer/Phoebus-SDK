#!/usr/bin/env python3
"""RAM config update/remove tests. No production paths or privileged writes."""
import ctypes as C
import os
from pathlib import Path
import subprocess
import tempfile
HERE=Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='rpk-config-',dir='/dev/shm') as td:
 d=Path(td);ram=d/'ram';ram.mkdir();store=d/'store';defaults=store/'usr/local/etc';defaults.mkdir(parents=True);f=defaults/'foo.conf';f.write_bytes(b'default1\n')
 wrapper=d/'wrapper.c';wrapper.write_text('''#include "config.h"
int prepare(const char *data,unsigned len,const char *root,char *e,unsigned n){struct rpk_package p;if(rpk_pkginfo_parse(data,len,&p,e,n))return -1;return rpk_config_prepare(&p,root,e,n);}
int removed(const char *data,unsigned len,char *e,unsigned n){struct rpk_package p;if(rpk_pkginfo_parse(data,len,&p,e,n))return -1;return rpk_config_removed(&p,e,n);}
int target(const char *data,unsigned len,const char *rel,char *out,unsigned n){struct rpk_package p;char e[128];if(rpk_pkginfo_parse(data,len,&p,e,sizeof e))return -1;return rpk_config_target(&p,rel,out,n);}
''')
 so=d/'config.so'
 # Compile on disk (some hosts mount shared memory noexec); all mutable data is tmpfs.
 with tempfile.TemporaryDirectory(prefix='rpk-config-build-') as build:
  so=Path(build)/'config.so'
  subprocess.run(['cc','-shared','-fPIC','-std=c11','-Wall','-Wextra','-Werror',f'-DRPK_CONFIG_ROOT="{ram}"',f'-DRPK_CONFIG_OWNER={os.getuid()}','-I',str(HERE),str(wrapper),str(HERE/'config.c'),str(HERE/'metadata.c'),'-lcrypto','-o',str(so)],check=True)
  lib=C.CDLL(str(so));err=C.create_string_buffer(256)
  data=b'pkgname = foo\npkgver = 1\narch = mips\nisa = mips32r2\nendian = big\nfloat_abi = soft\nlibc = musl\nloader = /lib/ld.so.1\nos_abi_min = 1\nos_abi_max = 1\nsize = 9\nfile_count = 1\nbackup = usr/local/etc/foo.conf\n'
  def prepare(content=data):return lib.prepare(content,len(content),str(store).encode(),err,256)
  def removed():return lib.removed(data,len(data),err,256)
  mutable=ram/'etc/usr/local/etc/foo.conf'
  assert prepare()==0,err.value
  assert mutable.read_bytes()==b'default1\n'
  assert mutable.stat().st_mode&0o777==0o644
  out=C.create_string_buffer(512)
  assert lib.target(data,len(data),b'usr/local/etc/foo.conf',out,512)==1
  assert out.value==str(mutable).encode()
  assert lib.target(data,len(data),b'usr/local/bin/foo',out,512)==0
  assert lib.target(data,len(data),b'usr/local/etc/foo.conf',out,2)==-1
  mutable.write_bytes(b'user edited\n');f.write_bytes(b'default2\n')
  assert prepare()==0,err.value
  assert mutable.read_bytes()==b'user edited\n'
  assert mutable.with_name('foo.conf.pacnew').read_bytes()==b'default2\n'
  mutable.chmod(0o600)
  assert removed()==0,err.value
  assert mutable.read_bytes()==b'user edited\n'
  save=mutable.with_name('foo.conf.pacsave')
  assert save.read_bytes()==b'user edited\n' and save.stat().st_mode&0o777==0o600
  new=mutable.with_name('foo.conf.pacnew');new.unlink();new.symlink_to(f)
  assert prepare()!=0
  new.unlink();save.unlink();save.symlink_to(f)
  assert removed()!=0
  save.unlink();mutable.unlink();mutable.symlink_to(f)
  assert prepare()!=0
  mutable.unlink();f.unlink();f.symlink_to(d/'outside')
  assert prepare()!=0
  f.unlink();f.write_bytes(b'x'*(1024*1024+1))
  assert prepare()!=0
  f.write_bytes(b'valid');defaults.rename(store/'saved');defaults.symlink_to(store/'saved')
  assert prepare()!=0
  assert prepare(data+b'backup = usr/local/etc/foo.conf\n')!=0
  assert prepare(data.replace(b'usr/local/etc/foo.conf',b'usr/local/etc/../outside'))!=0
  assert prepare(data.replace(b'usr/local/etc/foo.conf',b'usr/local/bin/foo'))!=0
  print('config: initial defaults, preserved edits, pacnew, pacsave, restrictive modes, target lookup, path/link/size/duplicate rejection passed')
