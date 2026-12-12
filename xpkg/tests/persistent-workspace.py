#!/usr/bin/env python3
"""Exercise real persistent workspace creation before a mocked absent /run.
Only the identity/filesystem checks are mocked; all mkdir/chmod/FD operations
run on a disposable fixture. No mount operation is reached.
"""
from pathlib import Path
import subprocess,tempfile
source=(Path(__file__).resolve().parents[1]/'ram.c').read_text()
function=source[source.index('static int prepare_persistent('):source.index('\nint rpk_prepare_ram(')]
with tempfile.TemporaryDirectory() as temporary:
 root=Path(temporary);(root/'data').mkdir();code=root/'test.c';exe=root/'test'
 code.write_text(r'''#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <linux/magic.h>
#include <unistd.h>
static const char *fixture;
static int safe_open(const char *path,int flags){char full[4096];snprintf(full,sizeof full,"%s%s",fixture,path);return open(full,flags);}
static int owner_stat(int fd,struct stat *s){int rc=fstat(fd,s);if(!rc)s->st_uid=0;return rc;}
static int data_fs(int fd,struct statfs *s){(void)fd;memset(s,0,sizeof *s);s->f_type=0x24051905;return 0;}
static int mount_identity(int fd,unsigned long long *id){(void)fd;(void)id;return -1;}
#define open safe_open
#define fstat owner_stat
#define fstatfs(...) data_fs(__VA_ARGS__)
'''+function+r'''
int main(int argc,char **argv){
 if(argc!=2)return 2;
 fixture=argv[1];umask(077);char error[256],path[4096];struct stat st;
 /* Fail only after creating the persistent directory: /run does not exist. */
 if(prepare_persistent(error,sizeof error)!=-1)return 3;
 snprintf(path,sizeof path,"%s/data/xpkg",fixture);
 if(stat(path,&st)||(st.st_mode&0777)!=0755)return 4;
 if(chmod(path,0700))return 5;
 /* An existing private directory must not be silently broadened. */
 if(prepare_persistent(error,sizeof error)!=-1)return 6;
 if(stat(path,&st)||(st.st_mode&0777)!=0700)return 7;
 return 0;
}
''')
 subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror',str(code),'-o',str(exe)],check=True)
 subprocess.run([str(exe),str(root)],check=True)
print('PASS real persistent workspace mkdir/fchmod under umask077 and existing private directory preservation; no mounts performed')
