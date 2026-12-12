#!/usr/bin/env python3
"""Run the actual storage adapter against a temporary Linux-shaped tree."""
import json
import subprocess
import tempfile
from pathlib import Path

src = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as tmp:
    base = Path(tmp)
    def put(name, value):
        f = base / name
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(str(value)+'\n')

    put('test.c', r'''
#include "common.h"
#include "platform.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statfs.h>
static int mock_fs(const char *dir,struct statfs *fs) {
  if(strstr(dir,"/data")==NULL)return -1;
  *fs=(struct statfs){.f_type=0x24051905,.f_bsize=4096,.f_blocks=15000,
                      .f_bfree=14000,.f_bavail=13500};
  return 0;
}
#define statfs(p,b) mock_fs(p,b)
#include "maintenance.h"
int main(int argc,char **argv){
  if(argc!=2)return 2;
  strcpy(mgmt_prefix,argv[1]);mgmt_test=true;
  char data[2048];
  if(storage_report(data,sizeof(data))<0)return 1;
  puts(data);
}
''')
    subprocess.run(['cc','-std=c11','-D_GNU_SOURCE','-DMGMT_TEST','-ffunction-sections',
                    '-fdata-sections','-Wl,--gc-sections','-I',src,base/'test.c',
                    src/'common.c','-lcrypto','-o',base/'test'],check=True)
    def read():
        return subprocess.run([base/'test',base],capture_output=True,text=True)
    table='ubi3:rootdata /data ubifs rw 0 0'
    put('proc/self/mounts',table)
    (base/'proc/mounts').symlink_to('self/mounts')
    for i,name,offset,size in [(0,'boot',0,1),(1,'env',1,1),(4,'system',2,126)]:
        prefix=f'sys/class/mtd/mtd{i}/'
        put(prefix+'name',name)
        put(prefix+'size',size<<20)
        put(prefix+'offset',offset<<20)
        put(prefix+'erasesize',131072)
    u='sys/class/ubi/ubi3'
    for key,num in [('mtd_num',4),('eraseblock_size',126976),
                    ('avail_eraseblocks',23),('reserved_for_bad',20)]:
        put(u+'/'+key,num)
    for i,name,blocks in [(3,'kernel',397),(6,'rootdata',562)]:
        put(f'{u}_{i}/name',name)
        put(f'{u}_{i}/reserved_ebs',blocks)
        put(f'{u}_{i}/usable_eb_size',126976)
    put(u+'_3/data_bytes',30000000)
    put('usr/share/firmware-release','test')
    for preamble in ('','none /unrelated tmpfs ro 0 0\n'*400):
        put('proc/self/mounts',preamble+table)
        result=read()
        assert result.returncode==0, 'expected working mount discovery via /proc/self/mounts'
        d=json.loads(result.stdout)
        assert d['kernel']==30000000 and d['rootVolume']==562*126976
        assert d['used']==4096000 and d['available']==13500*4096
        assert d['system']==126*1048576 and d['release']=='test'
    put(u+'/mtd_num',2)
    assert read().returncode==1
    put(u+'/mtd_num',4)
    put('proc/self/mounts','ubi3:unrelated /data ubifs rw 0 0')
    assert read().returncode==1
print('PASS storage provider with symlinked /proc/mounts, late mount, nonzero UBI and wrong-volume rejection')
