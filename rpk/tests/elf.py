#!/usr/bin/env python3
"""Construct ELF32 MSB fixtures, inspect without executing any payload."""
import ctypes as C
from pathlib import Path
import struct
import subprocess
import tempfile
HERE=Path(__file__).resolve().parents[1]
def fixture(runpath=b'$ORIGIN/../lib',interpreter=b'/lib/ld.so.1',fp=5,cpr1=1,flags=0x70001007,needed=b'libc.so.0',rpath=False):
 b=bytearray(512)
 b[:16]=b'\x7fELF\x01\x02\x01'+bytes(9)
 struct.pack_into('>HHIIIIIHHHHHH',b,16,2,8,1,0x1000,52,0,flags,52,32,4,40,0,0)
 def ph(i,t,off,size,va=0):struct.pack_into('>IIIIIIII',b,52+i*32,t,off,va,va,size,size,5,4)
 ph(0,1,0,len(b),0x1000);ph(1,0x70000003,192,24);ph(2,2,224,40);ph(3,3,384,len(interpreter)+1)
 b[192:216]=struct.pack('>HBBBBBBIIII',0,32,2,1,cpr1,0,fp,0,0,0,0)
 strings=b'\0'+runpath+b'\0'+needed+b'\0'
 b[320:320+len(strings)]=strings
 for i,(tag,value) in enumerate([(5,0x1000+320),(10,len(strings)),(15 if rpath else 29,1),(1,len(runpath)+2),(0,0)]):struct.pack_into('>II',b,224+i*8,tag,value)
 b[384:384+len(interpreter)+1]=interpreter+b'\0'
 return b
with tempfile.TemporaryDirectory() as td:
 d=Path(td);subprocess.run(['cc','-shared','-fPIC','-std=c11','-Wall','-Wextra','-Werror',str(HERE/'elf.c'),'-o',str(d/'elf.so')],check=True)
 lib=C.CDLL(str(d/'elf.so'));lib.rpk_elf_validate_tree.argtypes=[C.c_char_p,C.c_void_p,C.c_uint]
 root=d/'payload';(root/'usr/local/bin').mkdir(parents=True);(root/'usr/local/lib').mkdir();path=root/'usr/local/bin/foo';err=C.create_string_buffer(256)
 def check(data,valid):
  path.write_bytes(data);rc=lib.rpk_elf_validate_tree(str(root).encode(),err,256);assert (rc==0)==valid,(rc,err.value)
 check(b'script or data',True)
 check(fixture(),True)
 check(fixture(fp=1),False)
 check(fixture(fp=3,cpr1=0),False)
 check(fixture(cpr1=0),False)
 check(fixture(cpr1=2),False)
 check(fixture(interpreter=b'/lib64/ld-linux.so.2'),False)
 check(fixture(runpath=b'/usr/lib'),False)
 check(fixture(runpath=b'$ORIGIN/../../../../lib'),False)
 check(fixture(runpath=b'$ORIGIN:'),False)
 check(fixture(rpath=True),False)
 check(fixture(needed=b'../lib/libc.so'),False)
 check(fixture(flags=0x70001207),False)
 check(fixture(flags=0x90001007),False)
 wrong=fixture();wrong[5]=1;check(wrong,False)
 check(b'\x7fELF',False)
 check(Path('/bin/true').read_bytes(),False)
 wrong=fixture();struct.pack_into('>I',wrong,28,0xfffffff0);check(wrong,False)
 check(fixture(),True)
 (root/'usr/local/bin/link').symlink_to('/bin/true')
 # ELF walk never follows links; MTREE is responsible for link containment.
 assert lib.rpk_elf_validate_tree(str(root).encode(),err,256)==0
 print('ELF: MIPS32 MSB O32 hard-float FPXX/interpreter/RUNPATH accepted; wrong ABI, host ELF, RPATH, dependency paths, malformed bounds rejected')
