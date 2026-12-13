/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <pwd.h>
#include <poll.h>
#include <sys/inotify.h>
#include <time.h>
struct config { unsigned port; int passwords,root; char lan[16]; };
static int secure_file(const char *path) {
 struct stat s;int f=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
 if(f<0)return -1;
 if(fstat(f,&s)||!S_ISREG(s.st_mode)||s.st_uid||s.st_nlink!=1||(s.st_mode&0077)||s.st_size>2048) {close(f);errno=EPERM;return -1;}
 return f;
}
static int parse(const char *path,struct config *c) {
 int f=secure_file(path);if(f<0)return -1;
 FILE *in=fdopen(f,"r");if(!in){close(f);return -1;}
 *c=(struct config){.port=20001,.passwords=1,.root=1,.lan="br0"};
 char line[256];unsigned seen=0;int rc=-1;
 while(fgets(line,sizeof line,in)) {
  size_t n=strlen(line);if(n==sizeof(line)-1&&line[n-1]!='\n')goto out;
  if(n&&line[n-1]=='\n')line[--n]=0;
  if(!n||line[0]=='#')continue;
  char *v=strchr(line,'=');if(!v)goto out;*v++=0;
  unsigned bit;
  if(!strcmp(line,"port")) {
   bit=1;char *end;errno=0;unsigned long p=strtoul(v,&end,10);
   if(!*v||strspn(v,"0123456789")!=strlen(v)||*end||errno||p<1||p>65535)goto out;
   if(p>=2230&&p<=2233)goto out; /* reserved lease listeners */
   c->port=(unsigned)p;
  } else if(!strcmp(line,"password_auth")) {
   bit=2;if(!strcmp(v,"yes"))c->passwords=1;else if(!strcmp(v,"no"))c->passwords=0;else goto out;
  } else if(!strcmp(line,"root_login")) {
   bit=4;if(!strcmp(v,"no"))c->root=0;else if(!strcmp(v,"key-only"))c->root=1;else if(!strcmp(v,"yes"))c->root=2;else goto out;
  } else if(!strcmp(line,"lan_interface")) {
   bit=8;size_t k=strlen(v);if(!k||k>=sizeof(c->lan))goto out;
   for(size_t i=0;i<k;i++)if(!strchr("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-",v[i]))goto out;
   strcpy(c->lan,v);
  } else goto out;
  if(seen&bit)goto out;
  seen|=bit;
 }
 if(ferror(in)||seen!=15)goto out;
 rc=0;
out:fclose(in);return rc;
}
/* Foreground Dropbear publishes this only after at least one successful
 * listen(). Watch before reading to cover both startup orderings. */
static int published(const char *pid) {
 char text[32];
 int f=secure_file("/var/run/dropbear.pid");
 if(f<0)return 0;
 ssize_t n=read(f,text,sizeof(text));
 close(f);
 return n==(ssize_t)strlen(pid)+1 && text[n-1]=='\n' && !memcmp(pid,text,n-1);
}
static long long monotonic_ms(void) {
 struct timespec ts;
 if(clock_gettime(CLOCK_MONOTONIC,&ts))return -1;
 return (long long)ts.tv_sec*1000+ts.tv_nsec/1000000;
}
static int wait_listener(const char *pid) {
 if(!*pid||strlen(pid)>10||strspn(pid,"0123456789")!=strlen(pid))return 1;
 int f=inotify_init1(IN_CLOEXEC|IN_NONBLOCK), result=1;
 if(f<0)return 1;
 if(inotify_add_watch(f,"/var/run",IN_CLOSE_WRITE|IN_MOVED_TO)<0)goto done;
 long long start=monotonic_ms();
 if(start<0)goto done;
 struct pollfd event={.fd=f,.events=POLLIN};
 if(published(pid)){result=0;goto done;}
 for(;;) {
  long long now=monotonic_ms();
  if(now<start||now-start>=2000)break;
  int r=poll(&event,1,(int)(2000-(now-start)));
  if(r<0&&errno==EINTR)continue;
  if(r<=0||!(event.revents&POLLIN))break;
  char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
  ssize_t n=read(f,buf,sizeof(buf));
  if(n<0&&(errno==EAGAIN||errno==EINTR))continue;
  if(n<=0)break;
  for(ssize_t pos=0;pos<n;) {
   struct inotify_event *e=(struct inotify_event *)(buf+pos);
   if(e->mask&IN_IGNORED)goto done;
   if(((e->mask&IN_Q_OVERFLOW)||(e->len&&!strcmp(e->name,"dropbear.pid")))&&published(pid)) {
    result=0;
    goto done;
   }
   pos+=sizeof(*e)+e->len;
  }
 }
done:
 close(f);
 return result;
}
int main(int argc,char **argv) {
 if(argc!=3||geteuid())return 2;
 if(!strcmp(argv[1],"--wait-listener"))return wait_listener(argv[2]);
 if(!strcmp(argv[1],"--permissions")) {
  if(strcmp(argv[2],"admin")&&strcmp(argv[2],"root"))return 2;
  struct passwd *user=getpwnam(argv[2]);if(!user)return 1;
  const char *home=!strcmp(argv[2],"root")?"/root":"/home/admin";
  int d=open(home,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(d<0)return 1;
  if(mkdirat(d,".ssh",0700)&&errno!=EEXIST){close(d);return 1;}
  int keys=openat(d,".ssh",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);close(d);if(keys<0)return 1;
  struct stat ds;
  if(fstat(keys,&ds)||((ds.st_uid!=user->pw_uid||ds.st_gid!=user->pw_gid)&&fchown(keys,user->pw_uid,user->pw_gid))||
     ((ds.st_mode&0777)!=0700&&fchmod(keys,0700))){close(keys);return 1;}
  int f=openat(keys,"authorized_keys",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
  if(f<0) {int rc=errno==ENOENT?0:1;close(keys);return rc;}
  struct stat st;int rc=fstat(f,&st)||!S_ISREG(st.st_mode)||st.st_nlink!=1||
   (st.st_uid!=0&&st.st_uid!=user->pw_uid)||
   ((st.st_uid!=user->pw_uid||st.st_gid!=user->pw_gid)&&fchown(f,user->pw_uid,user->pw_gid))||
   ((st.st_mode&0777)!=0600&&fchmod(f,0600));
  close(f);close(keys);return rc?1:0;
 }
 struct config c;
 if(parse(argv[2],&c)) {fprintf(stderr,"ssh-config: invalid configuration or unsafe permissions\n");return 1;}
 if(!strcmp(argv[1],"--port")) {printf("%u\n",c.port);return 0;}
 if(!strcmp(argv[1],"--lan")) {puts(c.lan);return 0;}
 if(!strcmp(argv[1],"--check"))return 0;
 if(strcmp(argv[1],"--run"))return 2;
 if(!c.passwords) {
  /* This proof is created only after an actual SSH public-key login test.
   * Changed or missing keys invalidate it; shell helper verifies its digest. */
  if(access("/run/ssh/key-access-verified",F_OK)) {fputs("ssh-config: key access not validated\n",stderr);return 1;}
 }
 char port[8];snprintf(port,sizeof port,"%u",c.port);
 char *args[24];int n=0;
 args[n++]="/sbin/dropbear";args[n++]="-F";
 args[n++]="-p";args[n++]=port;
 if(!c.passwords)args[n++]="-s";
 if(!c.root)args[n++]="-w";else if(c.root==1)args[n++]="-g";
 args[n++]="-r";args[n++]="/ssh/dropbear_ecdsa_host_key";
 args[n++]="-r";args[n++]="/ssh/dropbear_ed25519_host_key";
 args[n]=NULL;execv(args[0],args);perror("dropbear exec");return 1;
}
