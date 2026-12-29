/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "firmware.h"
#include "rpk.h"
#include "repository.h"
#include "security.h"
#include "transaction.h"
#include "progress.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <mtd/ubi-user.h>
#include <openssl/evp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#define STAGING "/run/rpk-firmware"
static int fail(char *e,unsigned n,const char *s) { if(n)snprintf(e,n,"%s",s);return -1; }
static int text(const char *path,char *out,size_t cap) {
 int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);struct stat s;
 if(fd<0)return -1;
 if(fstat(fd,&s)||!S_ISREG(s.st_mode)){close(fd);return -1;}
 size_t used=0;
 while(used<cap-1){ssize_t got=read(fd,out+used,cap-1-used);if(got<0&&errno==EINTR)continue;if(got<0){close(fd);return -1;}if(!got)break;used+=(size_t)got;}
 char extra;ssize_t last=read(fd,&extra,1);close(fd);
 if(last!=0||memchr(out,0,used))return -1;
 out[used]=0;return (int)used;
}
static int value(const char *path,char *out,size_t cap) {
 if(text(path,out,cap)<=0)return -1;
 size_t end=strcspn(out,"\r\n");
 if(strspn(out+end,"\r\n")!=strlen(out+end))return -1;
 out[end]=0;return 0;
}
static int number(const char *path,uint64_t *out) {
 char b[80],*end;if(value(path,b,sizeof b)||!*b)return -1;
 errno=0;unsigned long long v=strtoull(b,&end,0);
 if(errno||*end||*b=='-')return -1;
 *out=v;return 0;
}
static int allwrite(int fd,const void *data,size_t size) {
 const char *p=data;
 while(size){ssize_t r=write(fd,p,size);if(r<0&&errno==EINTR)continue;if(r<=0)return -1;p+=r;size-=(size_t)r;}return 0;
}
static int atomic_state(const struct rpk_security_paths *s,const char *name,const char *body) {
 int dir=open(s->root,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
 if(dir<0)return -1;
 char tmp[80];snprintf(tmp,sizeof tmp,".%s.new",name);
 int fd=openat(dir,tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
 if(fd<0&&errno==EEXIST){unlinkat(dir,tmp,0);fd=openat(dir,tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);}
 int rc=-1;
 if(fd<0)goto out;
 if(allwrite(fd,body,strlen(body))||fsync(fd))goto out;
 /* Invalidate before close: an error must never cause a second close. */
 int closing=fd;fd=-1;
 if(close(closing)||renameat(dir,tmp,dir,name)||fsync(dir))goto out;
 rc=0;
 out:
 if(fd>=0){int closing=fd;fd=-1;(void)close(closing);}
 if(rc)unlinkat(dir,tmp,0);
 close(dir);return rc;
}
static int lock_file(const char *path) {
 int fd=open(path,O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600);struct stat st;
 if(fd<0)return -1;
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid||(st.st_mode&0022)||flock(fd,LOCK_EX|LOCK_NB)){close(fd);return -1;}return fd;
}
static int hash_fd(int fd,uint64_t size,char hex[65],const char *label) {
 EVP_MD_CTX *ctx=EVP_MD_CTX_new();unsigned char buf[65536],digest[32];unsigned length;
 if(!ctx)return -1;
 int rc=-1;uint64_t pos=0;struct rpk_progress progress;
 rpk_progress_start(&progress,label,size);
 if(!EVP_DigestInit_ex(ctx,EVP_sha256(),NULL))goto out;
 while(pos<size){size_t amount=size-pos>sizeof buf?sizeof buf:(size_t)(size-pos);ssize_t got=pread(fd,buf,amount,(off_t)pos);
  if(got<0&&errno==EINTR)continue;
  if(got<=0||!EVP_DigestUpdate(ctx,buf,(size_t)got))goto out;
  pos+=(size_t)got;rpk_progress_update(&progress,pos,0);
 }
 if(!EVP_DigestFinal_ex(ctx,digest,&length)||length!=32)goto out;
 for(unsigned i=0;i<32;i++)snprintf(hex+i*2,3,"%02x",digest[i]);
 rpk_progress_update(&progress,pos,1);rc=0;
 out:EVP_MD_CTX_free(ctx);return rc;
}
static int stage_open(const char *path) {
 /* A single child of the dedicated non-executable RAM mount. */
 if(strncmp(path,STAGING"/",sizeof(STAGING))||!path[sizeof(STAGING)]||strchr(path+sizeof(STAGING),'/'))return -1;
 int parent=open(STAGING,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 struct statfs fs;struct stat st;
 if(parent<0)return -1;
 if(fstatfs(parent,&fs)||fs.f_type!=0x01021994||!(fs.f_flags&MS_NOEXEC)||fstat(parent,&st)||st.st_uid||(st.st_mode&0077)){close(parent);return -1;}
 int fd=openat(parent,path+sizeof(STAGING),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);close(parent);
 if(fd<0)return -1;
 if(fstat(fd,&st)||st.st_uid||(st.st_mode&0077)){close(fd);return -1;}return fd;
}
static int staged_file(int dir,const char *name,uint64_t maximum) {
 int fd=openat(dir,name,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);struct stat st;
 if(fd<0)return -1;
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid||(st.st_mode&0077)||st.st_nlink!=1||st.st_size<=0||(uint64_t)st.st_size>maximum){close(fd);return -1;}return fd;
}
static int target_identity(const struct rpk_firmware_manifest *m) {
 char b[1024],arch[32],isa[32],endian[16],fp[32],libc[64],loader[128],os[64],extra;
 if(value("/etc/rpk/board",b,sizeof b)||strcmp(b,m->board)||strcmp(b,"rtl9607cv2")||
 value("/etc/rpk/device",b,sizeof b)||strcmp(b,m->device)||
 value("/etc/rpk/calibration",b,sizeof b)||strcmp(b,m->calibration)||
 text("/etc/rpk/abi",b,sizeof b)<0||sscanf(b,"%31s %31s %15s %31s %63s %127s %63s %c",arch,isa,endian,fp,libc,loader,os,&extra)!=7||
 strcmp(arch,"mips")||strcmp(isa,"mips32")||strcmp(fp,"hard-float-fpxx")||strcmp(endian,"big")||strcmp(libc,m->libc)||strcmp(loader,m->loader)||strcmp(os,m->os_abi))return -1;
 return 0;
}
/* Only return a kernel volume whose device node and physical parent agree. */
static int kernel_volume(uint64_t bytes,char *e,unsigned n) {
 char schema[32];struct statfs fs;
 if(value("/data/config-v2/schema",schema,sizeof schema)||strcmp(schema,"2")||statfs("/data",&fs)||(unsigned long)fs.f_type!=0x24051905)return fail(e,n,"schema-2 persistent rootdata is required");
 FILE *mounts=fopen("/proc/mounts","re");char src[256],point[256],type[64],line[1024];char mounted[64]="";
 if(!mounts)return -1;
 while(fgets(line,sizeof line,mounts))if(sscanf(line,"%255s %255s %63s",src,point,type)==3&&!strcmp(point,"/data")&&!strcmp(type,"ubifs"))snprintf(mounted,sizeof mounted,"%.63s",src);
 fclose(mounts);
 DIR *directory=opendir("/sys/class/ubi");struct dirent *entry;int found=-1;
 if(!directory)return -1;
 while((entry=readdir(directory))) {
  unsigned ubi,vol;char tail;
  if(sscanf(entry->d_name,"ubi%u_%u%c",&ubi,&vol,&tail)!=2)continue;
  char path[256],name[80],dev[80],rootname[80];uint64_t reserved,usable,mtd,offset,size,upd,corrupt;
#define ATTR(file) snprintf(path,sizeof path,"/sys/class/ubi/ubi%u_%u/" file,ubi,vol)
  ATTR("name");if(value(path,name,sizeof name)||strcmp(name,"kernel"))continue;
  ATTR("type");if(value(path,name,sizeof name)||strcmp(name,"static"))continue;
  ATTR("reserved_ebs");if(number(path,&reserved))continue;
  ATTR("usable_eb_size");if(number(path,&usable)||!usable||reserved>UINT64_MAX/usable||bytes>reserved*usable)continue;
  ATTR("upd_marker");if(number(path,&upd)||upd>1)continue;
  ATTR("corrupted");if(number(path,&corrupt)||corrupt>1)continue;
  ATTR("dev");if(value(path,dev,sizeof dev))continue;
  snprintf(path,sizeof path,"/sys/class/ubi/ubi%u/mtd_num",ubi);if(number(path,&mtd)||mtd>4095)continue;
  snprintf(path,sizeof path,"/sys/class/mtd/mtd%llu/name",(unsigned long long)mtd);if(value(path,name,sizeof name)||strcmp(name,"system"))continue;
  snprintf(path,sizeof path,"/sys/class/mtd/mtd%llu/offset",(unsigned long long)mtd);if(number(path,&offset)||offset!=0x200000)continue;
  snprintf(path,sizeof path,"/sys/class/mtd/mtd%llu/size",(unsigned long long)mtd);if(number(path,&size)||size!=0x7e00000)continue;
  /* The partition's device link identifies the controller even when the
   * unregistered master has no sysfs MTD object. Match its bound driver. */
  snprintf(path,sizeof path,"/sys/class/mtd/mtd%llu/device/driver",(unsigned long long)mtd);
  char real[4096];if(!realpath(path,real))continue;
  char *slash=strrchr(real,'/');if(!slash||strcmp(slash+1,"phoebus-spinand-ro"))continue;
  snprintf(rootname,sizeof rootname,"ubi%u:rootdata",ubi);if(strcmp(mounted,rootname))continue;
  unsigned maj,min; if(sscanf(dev,"%u:%u%c",&maj,&min,&tail)!=2)continue;
  snprintf(path,sizeof path,"/dev/ubi%u_%u",ubi,vol);
  int fd=open(path,O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);struct stat st;
  if(fd<0)continue;
  if(fstat(fd,&st)||!S_ISCHR(st.st_mode)||major(st.st_rdev)!=maj||minor(st.st_rdev)!=min){close(fd);continue;}
  if(found>=0){close(fd);close(found);found=-1;break;}found=fd;
#undef ATTR
 }
 closedir(directory);if(found<0)fail(e,n,"no unique validated static kernel volume on system/rootdata");return found;
}
static int manifest_auth(int dir,const struct rpk_trust *trust,struct rpk_firmware_manifest *m,char *e,unsigned n) {
 int fd=staged_file(dir,"manifest",RPK_FIRMWARE_MANIFEST_MAX);
 int signature=staged_file(dir,"manifest.sig",256);char body[RPK_FIRMWARE_MANIFEST_MAX+1],sig[257];
 if(fd<0||signature<0){if(fd>=0)close(fd);if(signature>=0)close(signature);return fail(e,n,"unsafe firmware manifest");}
 ssize_t length=pread(fd,body,sizeof body-1,0),siglen=pread(signature,sig,sizeof sig-1,0);
 close(fd);close(signature);
 if(length<=0||siglen<=0||rpk_verify_firmware_bytes(trust,body,(size_t)length,sig,(size_t)siglen,e,n)||rpk_firmware_manifest_parse(body,(size_t)length,m,e,n))return -1;
 if(m->expires<=rpk_trusted_time()||target_identity(m))return fail(e,n,"firmware board/device/calibration/ABI or expiry mismatch");
 return 0;
}
static int verify_metadata(int dir,struct rpk_firmware_manifest *m,char *e,unsigned n) {
 const char *files[]={"authorization","authorization.sig","manifest","manifest.sig"};
 int fds[4]={-1,-1,-1,-1},rc=-1;char paths[4][128];
 for(unsigned i=0;i<4;i++) {
  fds[i]=staged_file(dir,files[i],i==0?65536:4096);
  if(fds[i]<0){fail(e,n,"unsafe or missing firmware metadata");goto out;}
  snprintf(paths[i],sizeof paths[i],"/proc/self/fd/%d/%s",dir,files[i]);
 }
 if(rpk_trust_update(paths[0],paths[1],e,n))goto out;
 struct rpk_trust trust;
 if(rpk_load_trust(&trust,e,n)||manifest_auth(dir,&trust,m,e,n))goto out;
 rc=0;
 out:for(unsigned i=0;i<4;i++)if(fds[i]>=0)close(fds[i]);return rc;
}
static void changed_image(int signal_number) {
 (void)signal_number;
 static const char message[]="Firmware staging changed; installation aborted. Check firmware status before recovery.\n";
 (void)write(STDERR_FILENO,message,sizeof message-1);
 _exit(1);
}
static int verify_stage(int dir,struct rpk_firmware_manifest *m,int *image,char *e,unsigned n) {
 if(verify_metadata(dir,m,e,n))return -1;
 struct sigaction action;memset(&action,0,sizeof action);action.sa_handler=changed_image;
 sigemptyset(&action.sa_mask);
 if(sigaction(SIGIO,&action,NULL))return fail(e,n,"cannot protect staged image against concurrent mutation");
 int fd=staged_file(dir,"kernel.img",RPK_FIRMWARE_MAX_BYTES);char hash[65];struct stat st;
 if(fd<0)return fail(e,n,"unsafe or missing staged kernel image");
 if(fcntl(fd,F_SETLEASE,F_RDLCK)||fstat(fd,&st)||(uint64_t)st.st_size!=m->image_size||hash_fd(fd,m->image_size,hash,"Verify image")||strcmp(hash,m->sha256)||rpk_firmware_image_check_fd(fd,m->image_size,e,n)){
  close(fd);return fail(e,n,"firmware image size/SHA-256/CRC mismatch");
 }
 *image=fd;return 0;
}
int rpk_firmware_download(const char *base,char *e,unsigned n) {
 if(geteuid()||rpk_prepare_firmware_ram(e,n))return fail(e,n,"root and bounded firmware RAM staging required");
 if(!*base||strlen(base)>1024||strchr(base,'\n')||strchr(base,'\r'))return fail(e,n,"invalid release URL");
 char directory[]=STAGING"/release-XXXXXX";
 if(!mkdtemp(directory))return fail(e,n,"cannot create private firmware stage");
 int dir=stage_open(directory),rc=-1;
 if(dir<0)return fail(e,n,"firmware RAM staging policy invalid");
 const char *files[]={"authorization","authorization.sig","manifest","manifest.sig","kernel.img"};
 struct rpk_firmware_manifest manifest;memset(&manifest,0,sizeof manifest);
 for(unsigned i=0;i<5;i++) {
  char url[1200];snprintf(url,sizeof url,"%s%s%s",base,base[strlen(base)-1]=='/'?"":"/",files[i]);
  int fd=openat(dir,files[i],O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);size_t length=0;
  if(fd<0)goto out;
  uint64_t limit=i==4?manifest.image_size:i==0?65536:4096;
  int fetched=rpk_fetch_file_progress(url,(size_t)limit,i==4?manifest.image_size:0,files[i],fd,&length,e,n);
  if(!fetched&&fsync(fd))fetched=-1;

  close(fd);if(fetched)goto out;
  if(i==3&&verify_metadata(dir,&manifest,e,n))goto out;
 }
 int image=-1;
 if(verify_stage(dir,&manifest,&image,e,n))goto out;
 close(image);printf("Verified firmware staged at %s\n",directory);rc=0;
 out:if(rc){for(unsigned i=0;i<5;i++)unlinkat(dir,files[i],0);}
 close(dir);if(rc)rmdir(directory);return rc;
}
/* A mapped /system holds the kernel volume open. Move it back to sealed
 * RAM before touching the rollback floor, journal or volume. Older images
 * have neither the helper nor any mapping. */
static int detach_system(void)
{
 struct stat st;
 const char *helper="/rescue/system-map";
 if(lstat(helper,&st))return errno==ENOENT ? 0 : -1;
 if(!S_ISREG(st.st_mode)||st.st_uid||(st.st_mode&0022)||!(st.st_mode&0100))return -1;
 pid_t child=fork();
 if(child<0)return -1;
 if(!child){execl(helper,helper,"pin",(char *)NULL);_exit(127);}
 int status;
 while(waitpid(child,&status,0)<0)if(errno!=EINTR)return -1;
 return WIFEXITED(status)&&!WEXITSTATUS(status) ? 0 : -1;
}
int rpk_firmware_install(const char *path,int reboot_after,char *e,unsigned n) {
 int dir=-1,image=-1,volume=-1,package=-1,security_lock=-1,config_lock=-1,persistent_lock=-1,rc=-1,pending=0;
 struct rpk_security_paths security;struct rpk_firmware_manifest manifest;
 if(geteuid()||rpk_prepare_ram(e,n)||rpk_prepare_firmware_ram(e,n)||rpk_security_prepare("/run/rpk",&security,e,n))return fail(e,n,"protected persistent package/security storage required");
 if(strcmp(security.root,"/data/rpk/security"))return fail(e,n,"firmware rollback protection requires persistent storage");
 dir=stage_open(path);if(dir<0)return fail(e,n,"firmware stage must be a root-only directory in firmware RAM");
 /* Signature authorization update obtains the same package/security locks. */
 if(verify_stage(dir,&manifest,&image,e,n))goto out;
 persistent_lock=lock_file("/run/persistent-config.lock");
 if(persistent_lock<0){fail(e,n,"persistent configuration initialization busy");goto out;}
 config_lock=lock_file("/data/config/lock");
 if(config_lock<0){fail(e,n,"configuration transaction busy");goto out;}
 struct stat guard;
 if(!lstat("/run/service-recovery-mode",&guard)||errno!=ENOENT){fail(e,n,"configuration recovery mode; firmware install refused");goto out;}
 if(!lstat("/data/config/pending",&guard)||errno!=ENOENT){fail(e,n,"configuration recovery pending; firmware install refused");goto out;}
 package=lock_file("/run/rpk/lock");if(package<0){fail(e,n,"package transaction busy");goto out;}
 struct rpk_trust current_trust;struct rpk_firmware_manifest current_manifest;
 if(rpk_load_trust(&current_trust,e,n)||manifest_auth(dir,&current_trust,&current_manifest,e,n))goto out;
 if(memcmp(&manifest,&current_manifest,sizeof manifest)){fail(e,n,"staged manifest changed during verification");goto out;}
 security_lock=lock_file(security.lock);if(security_lock<0){fail(e,n,"security transaction busy");goto out;}
 char old[256],known[65],extra;unsigned long long sequence=0;
 int length=text(security.firmware,old,sizeof old);
 if(length<0&&errno!=ENOENT){fail(e,n,"firmware rollback state unreadable");goto out;}
 if(length>=0&&(sscanf(old,"%llu %64s %c",&sequence,known,&extra)!=2||!sequence||strlen(known)!=64||strspn(known,"0123456789abcdef")!=64)){fail(e,n,"invalid firmware rollback state");goto out;}
 if(manifest.sequence<sequence||(manifest.sequence==sequence&&strcmp(known,manifest.sha256))){fail(e,n,"firmware rollback or sequence reuse rejected");goto out;}
 volume=kernel_volume(manifest.image_size,e,n);if(volume<0)goto out;
 if(detach_system()){fail(e,n,"cannot verify RAM backing for /system; update cancelled before write");goto out;}
 char state[256];snprintf(state,sizeof state,"%llu %s\n",(unsigned long long)manifest.sequence,manifest.sha256);
 if(atomic_state(&security,"firmware.accepted",state)){fail(e,n,"cannot persist firmware rollback floor");goto out;}
 snprintf(state,sizeof state,"pending %llu %s\n",(unsigned long long)manifest.sequence,manifest.sha256);
 if(atomic_state(&security,"firmware.journal",state)){fail(e,n,"cannot persist pending firmware transaction");goto out;}
 pending=1;
 int64_t size=(int64_t)manifest.image_size;
 if(ioctl(volume,UBI_IOCVOLUP,&size)){fail(e,n,"kernel volume update could not start");goto out;}
 unsigned char buffer[65536];uint64_t position=0;struct rpk_progress progress;
 rpk_progress_start(&progress,"Write kernel",manifest.image_size);
 while(position<manifest.image_size) {
  size_t amount=manifest.image_size-position>sizeof buffer?sizeof buffer:(size_t)(manifest.image_size-position);
  ssize_t got=pread(image,buffer,amount,(off_t)position);
  if(got<0&&errno==EINTR)continue;
  if(got<=0||allwrite(volume,buffer,(size_t)got)){fail(e,n,"kernel write failed; explicit firmware recovery required");goto out;}
  position+=(size_t)got;rpk_progress_update(&progress,position,0);
 }
 rpk_progress_update(&progress,position,1);
 if(fsync(volume)){fail(e,n,"kernel volume synchronization failed");goto out;}
 char hash[65];
 if(hash_fd(volume,manifest.image_size,hash,"Read back kernel")||strcmp(hash,manifest.sha256)){fail(e,n,"kernel readback SHA-256 mismatch; explicit firmware recovery required");goto out;}
 snprintf(state,sizeof state,"verified %llu %s\n",(unsigned long long)manifest.sequence,manifest.sha256);
 if(atomic_state(&security,"firmware.journal",state)){fail(e,n,"cannot persist verified firmware completion");goto out;}
 pending=0;rc=0;puts("Firmware kernel volume verified. Existing rootdata, configuration, packages and keys retained.");
 out:
 if(rc&&pending){char state[256];snprintf(state,sizeof state,"failed-recovery-required %llu %s\n",(unsigned long long)manifest.sequence,manifest.sha256);(void)atomic_state(&security,"firmware.journal",state);}
 if(volume>=0)close(volume);
 if(image>=0)close(image);
 if(dir>=0)close(dir);
 if(security_lock>=0)close(security_lock);
 if(package>=0)close(package);
 if(config_lock>=0)close(config_lock);
 if(persistent_lock>=0)close(persistent_lock);
 if(!rc&&reboot_after){pid_t pid=fork();if(pid==0){execl("/sbin/reboot","reboot",(char*)NULL);_exit(127);}int status;if(pid<0||waitpid(pid,&status,0)!=pid||!WIFEXITED(status)||WEXITSTATUS(status))return fail(e,n,"firmware verified but clean reboot request failed");}
 return rc;
}
int rpk_firmware_status(char *e,unsigned n) {
 struct rpk_security_paths security;char path[256],body[512];
 if(rpk_security_prepare("/run/rpk",&security,e,n))return -1;
 snprintf(path,sizeof path,"%s/firmware.journal",security.root);
 int size=text(path,body,sizeof body);
 if(size<0){if(errno!=ENOENT)return fail(e,n,"firmware journal unreadable");puts("No firmware transaction recorded.");return 0;}
 char state[64],hash[65],extra,canonical[256];unsigned long long sequence;
 if(sscanf(body,"%63s %llu %64s %c",state,&sequence,hash,&extra)!=3||!sequence||strlen(hash)!=64||strspn(hash,"0123456789abcdef")!=64)
  return fail(e,n,"firmware journal invalid; explicit recovery required");
 snprintf(canonical,sizeof canonical,"%s %llu %s\n",state,sequence,hash);
 if(strcmp(canonical,body))return fail(e,n,"firmware journal framing invalid; explicit recovery required");
 printf("Firmware transaction: %s",body);
 if(strcmp(state,"verified"))puts("RECOVERY REQUIRED: transaction is pending or failed; do not report this update as complete. Reinstall a verified release explicitly.");
 else {
  char accepted[256];snprintf(canonical,sizeof canonical,"%llu %s\n",sequence,hash);
  if(text(security.firmware,accepted,sizeof accepted)<=0||strcmp(canonical,accepted))
   return fail(e,n,"firmware journal and rollback state disagree; explicit recovery required");
 }
 return 0;
}
