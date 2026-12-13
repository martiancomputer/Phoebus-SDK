/* SPDX-License-Identifier: GPL-2.0-or-later
 * Small configuration tree merger. Never follows directory symlinks, never
 * overlays executable firmware. Three-way merge uses previous factory files.
 */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static void die(const char *s) { perror(s); exit(1); }
/* A failed directory read must not be mistaken for a complete generation.
 * On 32-bit systems directory offsets can exceed the narrow readdir ABI. */
static struct dirent *next_entry(DIR *stream) {
 errno=0;
 struct dirent *entry=readdir(stream);
 if(!entry && errno)die("read configuration directory");
 return entry;
}
static int exists(int d,const char *n,struct stat *s) {
 if(!fstatat(d,n,s,AT_SYMLINK_NOFOLLOW)) return 1;
 if(errno!=ENOENT) die("stat configuration");
 return 0;
}
static int dir(int d,const char *n,int create) {
 if(create && mkdirat(d,n,0700) && errno!=EEXIST) die("mkdir");
 int f=openat(d,n,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if(f<0) die("open directory");
 return f;
}
static int same(int a,int b,const char *n) {
 struct stat x,y;
 if(a<0||!exists(a,n,&x)||!exists(b,n,&y)) return 0;
 if((x.st_mode&07777)!=(y.st_mode&07777)||x.st_uid!=y.st_uid||x.st_gid!=y.st_gid||
    (x.st_mode&S_IFMT)!=(y.st_mode&S_IFMT)) return 0;
 if(S_ISLNK(x.st_mode)) {
  char p[PATH_MAX],q[PATH_MAX]; ssize_t u=readlinkat(a,n,p,sizeof p),v=readlinkat(b,n,q,sizeof q);
  return u>=0&&u==v&&!memcmp(p,q,(size_t)u);
 }
 if(!S_ISREG(x.st_mode)||x.st_size!=y.st_size) return 0;
 int f=openat(a,n,O_RDONLY|O_NOFOLLOW),g=openat(b,n,O_RDONLY|O_NOFOLLOW);
 if(f<0||g<0) die("compare");
 char p[4096],q[4096]; int equal=1;
 for(;;) { ssize_t u=read(f,p,sizeof p),v=read(g,q,sizeof q);
  if(u<0||v<0)die("read");
  if(u!=v||(u>0&&memcmp(p,q,(size_t)u))) {equal=0;break;}
  if(!u)break;
 }
 close(f);close(g);return equal;
}
static void copy(int src,int dst,const char *n,const struct stat *s,int durable) {
 char tmp[64]; snprintf(tmp,sizeof tmp,".factory-%ld",(long)getpid());
 if(unlinkat(dst,tmp,0) && errno!=ENOENT)die("stale temporary");
 if(S_ISLNK(s->st_mode)) {
  char link[PATH_MAX]; ssize_t k=readlinkat(src,n,link,sizeof(link)-1);
  if(k<0||k==(ssize_t)sizeof(link)-1)die("readlink");
  link[k]=0;
  if(symlinkat(link,dst,tmp))die("symlink");
 } else if(S_ISREG(s->st_mode)) {
  int f=openat(src,n,O_RDONLY|O_NOFOLLOW),g=openat(dst,tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
  if(f<0||g<0)die("copy configuration");
  char buf[16384];ssize_t k;
  while((k=read(f,buf,sizeof buf))>0) {
   ssize_t off=0;while(off<k) {ssize_t w=write(g,buf+off,(size_t)(k-off));if(w<=0)die("write");off+=w;}
  }
  if(k<0||fchown(g,s->st_uid,s->st_gid)||fchmod(g,s->st_mode&07777)||(durable&&fsync(g)))die("sync file");
  close(f); if(close(g))die("close");
 } else { fprintf(stderr,"unsupported configuration file: %s\n",n);exit(1); }
 if(renameat(dst,tmp,dst,n)||(durable&&fsync(dst)))die("publish configuration");
}
static int conflicts;
static void merge(int src,int old,int dst,int baseline,const char *prefix,int initial) {
 DIR *stream=fdopendir(dup(src)); if(!stream)die("readdir");
 struct dirent *e;
 while((e=next_entry(stream))) {
  const char *n=e->d_name;struct stat s,t,o;
  if(!strcmp(n,".")||!strcmp(n,".."))continue;
  if(!exists(src,n,&s))die("source disappeared");
  int has=exists(dst,n,&t),had=old>=0&&exists(old,n,&o);
  if(S_ISDIR(s.st_mode)) {
   if(has&&!S_ISDIR(t.st_mode)) {fprintf(stderr,"configuration type conflict: %s/%s\n",prefix,n);conflicts++;continue;}
   int a=dir(src,n,0),b=had&&S_ISDIR(o.st_mode)?dir(old,n,0):-1,c=dir(dst,n,1),d=dir(baseline,n,1);
   if(!has&&(fchown(c,s.st_uid,s.st_gid)||fchmod(c,s.st_mode&07777)))die("directory permissions");
   char path[PATH_MAX];if(snprintf(path,sizeof path,"%s/%s",prefix,n)>=(int)sizeof path)die("path");
   merge(a,b,c,d,path,initial);close(a);if(b>=0)close(b);close(c);close(d);
  } else {
   /* Compare each factory entry only once, before touching active files. */
   int unchanged=had&&same(src,old,n);
   if(!has && (!had||initial))copy(src,dst,n,&s,1);
   else if(has&&had&&!unchanged&&same(old,dst,n))copy(src,dst,n,&s,1);
   else if(!initial&&had&&!unchanged&&!same(src,dst,n)) {
    fprintf(stderr,"configuration upgrade conflict: %s/%s\n",prefix,n);conflicts++;
   }
   /* The old factory baseline is private and immutable. Reuse unchanged
    * regular files; never hardlink administrator files into the baseline. */
   if(S_ISREG(s.st_mode) && unchanged) {
    if(linkat(old,n,baseline,n,0))die("link unchanged baseline");
   } else copy(src,baseline,n,&s,0);
  }
 }
 closedir(stream);
 /* Removed factory files are not silently retained as active service code. */
 if(old>=0) {
  stream=fdopendir(dup(old));if(!stream)die("old defaults");
  while((e=next_entry(stream))) {
   struct stat s,t;const char*n=e->d_name;
   if(!strcmp(n,".")||!strcmp(n,"..")||exists(src,n,&s)||!exists(dst,n,&t))continue;
   if(S_ISDIR(t.st_mode)) {fprintf(stderr,"obsolete configuration directory: %s/%s\n",prefix,n);conflicts++;continue;}
   if(same(old,dst,n)) {if(unlinkat(dst,n,0)||fsync(dst))die("remove obsolete default");}
   else {fprintf(stderr,"obsolete configuration override: %s/%s\n",prefix,n);conflicts++;}
  }closedir(stream);
 }
 if(fsync(dst)||fsync(baseline))die("sync directory");
}
/* UBIFS inherits SYNC/DIRSYNC for newly created configuration inodes.
 * GET before SET avoids rewriting unchanged flags during every boot. */
static void durable(int fd) {
 struct stat st;int flags;
 if(fstat(fd,&st)||ioctl(fd,FS_IOC_GETFLAGS,&flags))die("get durable flags");
 int wanted=flags|FS_SYNC_FL|(S_ISDIR(st.st_mode)?FS_DIRSYNC_FL:0);
 if(wanted!=flags && ioctl(fd,FS_IOC_SETFLAGS,&wanted))die("set durable flags");
 if(!S_ISDIR(st.st_mode))return;
 DIR *stream=fdopendir(dup(fd));if(!stream)die("durable tree");
 struct dirent *e;
 while((e=next_entry(stream))) {
  if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
  if(fstatat(fd,e->d_name,&st,AT_SYMLINK_NOFOLLOW))die("durable stat");
  if(S_ISLNK(st.st_mode))continue;
  if(!S_ISDIR(st.st_mode)&&!S_ISREG(st.st_mode))die("volatile inode in configuration");
  int child=openat(fd,e->d_name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
  if(child<0)die("durable open");
  durable(child);close(child);
 }
 closedir(stream);
}
int main(int argc,char **argv) {
 if(argc==2&&!strcmp(argv[1],"random-id")) {
  unsigned char bytes[16];size_t used=0;
  while(used<sizeof bytes) {ssize_t n=getrandom(bytes+used,sizeof bytes-used,0);if(n<0&&errno==EINTR)continue;if(n<=0)die("getrandom");used+=(size_t)n;}
  for(unsigned i=0;i<sizeof bytes;i++)printf("%02x",bytes[i]);
  puts("");return 0;
 }
 if(argc>=3&&!strcmp(argv[1],"durable-tree")) {
  for(int i=2;i<argc;i++) {
   int f=dir(AT_FDCWD,argv[i],0);
   durable(f);
   close(f);
  }
  return 0;
 }
 if(argc==3&&(!strcmp(argv[1],"sync")||!strcmp(argv[1],"syncfs"))) {
  int f=open(argv[2],O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(f<0 || (!strcmp(argv[1],"syncfs")?syncfs(f):fsync(f)))die("fsync");return close(f)?1:0;
 }
 if(argc!=6) {fprintf(stderr,"usage: persistent-tree merge DEFAULTS OLD ACTIVE NEXT | sync PATH\n");return 2;}
 int s=dir(AT_FDCWD,argv[2],0),old=-1,d=dir(AT_FDCWD,argv[4],0),b=dir(AT_FDCWD,argv[5],0);
 if(strcmp(argv[3],"-"))old=dir(AT_FDCWD,argv[3],0);
 merge(s,old,d,b,"",old<0);
 if(syncfs(b))die("sync staged defaults");
 close(s);if(old>=0)close(old);close(d);close(b);
 return conflicts?3:0;
}
