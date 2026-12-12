/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Host-only syscall fixtures. This source is never linked into xpkg. */
#define _GNU_SOURCE
#include <stdarg.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/mount.h>
#include <unistd.h>
#include <dirent.h>
#include <errno.h>
#include <time.h>
static int volume_fd=-1,update_started;
static const char *mode;
static const char *mapped(const char *p,char b[4096]) {
 if(!strncmp(p,"/proc/self/fd/",14))return p;
 snprintf(b,4096,"%s%s",getenv("FIXTURE"),p);return b;
}
static int fixture_open(const char *p,int flags,...) {
 char b[4096];mode_t permissions=0;
 if(flags&O_CREAT){va_list args;va_start(args,flags);permissions=va_arg(args,int);va_end(args);}
 int fd=open(mapped(p,b),flags,permissions);
 if(!strcmp(p,"/dev/ubi3_0")&&fd>=0)volume_fd=fd;
 return fd;
}
static FILE *fixture_fopen(const char *p,const char *m){char b[4096];return fopen(mapped(p,b),m);}
static DIR *fixture_opendir(const char *p){char b[4096];return opendir(mapped(p,b));}
static char *fixture_realpath(const char *p,char *resolved){(void)p;strcpy(resolved,!strcmp(mode,"bad-driver")?"/sys/bus/platform/drivers/wrong":"/sys/bus/platform/drivers/phoebus-spinand-ro");return resolved;}
static int fixture_fstat(int fd,struct stat *s){int rc=fstat(fd,s);if(!rc){s->st_uid=0;if(fd!=volume_fd){char p[80],target[4096];snprintf(p,sizeof p,"/proc/self/fd/%d",fd);ssize_t n=readlink(p,target,sizeof target-1);if(n>0){target[n]=0;if(strstr(target,"/sys/"))s->st_size=4096;}}}if(!rc&&fd==volume_fd){s->st_mode=S_IFCHR|0600;s->st_rdev=makedev(250,!strcmp(mode,"device-node")?2:1);}return rc;}
static int fixture_statfs(const char *p,struct statfs *s){(void)p;memset(s,0,sizeof *s);s->f_type=0x24051905;return 0;}
static int fixture_fstatfs(int fd,struct statfs *s){(void)fd;memset(s,0,sizeof *s);s->f_type=0x01021994;s->f_flags=MS_NOEXEC|MS_NODEV|MS_NOSUID;return 0;}
static int fixture_ioctl(int fd,unsigned long op,void *size){(void)op;(void)size;if(fd!=volume_fd)abort();if(!strcmp(mode,"ioctl")){errno=EIO;return -1;}if(!strcmp(mode,"interrupt"))_exit(88);if(!strcmp(mode,"mutate")){pid_t child=fork();if(child<0)abort();if(!child){for(int inherited=3;inherited<1024;inherited++)close(inherited);char p[4096];snprintf(p,sizeof p,"%s/run/rpk-firmware/release-test/kernel.img",getenv("FIXTURE"));int writer=open(p,O_WRONLY);if(writer>=0)close(writer);_exit(writer<0?1:0);}for(;;)pause();}update_started=1;return ftruncate(fd,0);}
static ssize_t fixture_write(int fd,const void *p,size_t n){if(fd==volume_fd&&!strcmp(mode,"write")){errno=EIO;return -1;}return write(fd,p,n);}
static ssize_t fixture_pread(int fd,void *p,size_t n,off_t offset){ssize_t got=pread(fd,p,n,offset);if(fd==volume_fd&&got>0&&update_started&&!strcmp(mode,"readback"))((char*)p)[0]^=1;return got;}
static int fixture_fsync(int fd){if(fd==volume_fd&&!strcmp(mode,"fsync")){errno=EIO;return -1;}return fsync(fd);}
static int fixture_lstat(const char *p,struct stat *s){char b[4096];return lstat(mapped(p,b),s);}
static char *fixture_mkdtemp(char *p){char b[4096];snprintf(b,sizeof b,"%s%s",getenv("FIXTURE"),p);if(!mkdtemp(b))return NULL;strcpy(p,b+strlen(getenv("FIXTURE")));return p;}
static int fixture_rmdir(const char *p){char b[4096];return rmdir(mapped(p,b));}
#define mkdtemp fixture_mkdtemp
#define rmdir fixture_rmdir
#define lstat fixture_lstat
static uid_t fixture_geteuid(void){return 0;}
#define geteuid fixture_geteuid
#define open fixture_open
#define fopen fixture_fopen
#define opendir fixture_opendir
#define realpath fixture_realpath
#define fstat fixture_fstat
#define statfs(...) fixture_statfs(__VA_ARGS__)
#define fstatfs(...) fixture_fstatfs(__VA_ARGS__)
#define ioctl fixture_ioctl
#define write fixture_write
#define pread fixture_pread
#define fsync fixture_fsync
#include "../firmware.c"
#undef mkdtemp
#undef rmdir
#undef lstat
#undef geteuid
#undef open
#undef fopen
#undef mkdtemp
#undef rmdir
#undef lstat
#undef geteuid
#undef opendir
#undef realpath
#undef fstat
#undef statfs
#undef fstatfs
#undef ioctl
#undef write
#undef pread
#undef fsync
static struct rpk_trust trusted;
uint64_t rpk_trusted_time(void){return (uint64_t)time(NULL);}
int rpk_prepare_ram(char *e,unsigned n){(void)e;(void)n;return 0;}
int rpk_prepare_firmware_ram(char *e,unsigned n){(void)e;(void)n;return 0;}
int rpk_security_prepare(const char *r,struct rpk_security_paths *s,char *e,unsigned n){(void)r;(void)e;(void)n;memset(s,0,sizeof *s);strcpy(s->root,"/data/rpk/security");strcpy(s->lock,"/data/rpk/security/trust.lock");strcpy(s->firmware,"/data/rpk/security/firmware.accepted");return 0;}
int rpk_trust_update(const char *auth,const char *sig,char *e,unsigned n){char p[4096],key[128];snprintf(p,sizeof p,"%s/etc/rpk/root.pub",getenv("FIXTURE"));FILE *f=fopen(p,"r");if(!f)return -1;if(!fgets(key,sizeof key,f)){fclose(f);return -1;}fclose(f);key[strcspn(key,"\n")]=0;return rpk_trust_load(key,auth,sig,0,rpk_trusted_time(),&trusted,e,n);}
int rpk_load_trust(struct rpk_trust *t,char *e,unsigned n){(void)e;(void)n;*t=trusted;return 0;}

int main(int argc,char **argv){char error[512]="";mode=getenv("FAIL_POINT");if(!mode)mode="";int rc=argc==3&&!strcmp(argv[1],"download")?rpk_firmware_download(argv[2],error,sizeof error):argc==2&&!strcmp(argv[1],"status")?rpk_firmware_status(error,sizeof error):rpk_firmware_install("/run/rpk-firmware/release-test",0,error,sizeof error);if(rc)fprintf(stderr,"REJECTED: %s\n",error);return rc?1:0;}
