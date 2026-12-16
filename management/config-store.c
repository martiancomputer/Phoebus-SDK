/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "config-store.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>
#include <openssl/evp.h>

#define STORE_LIMIT (2u * 1024u * 1024u)
#define FILE_LIMIT 65536u
#define ABSENT UINT32_MAX
/* Stable indices are the on-flash schema. Append entries, never reorder them.
 * Paths are fixed by firmware and never read from the snapshot or a request.
 */
static const char *const files[] = {
 "etc/hostapd-2g.conf", "etc/hostapd.conf",
 "etc/hostapd-iot2.conf", "etc/hostapd-iot5.conf",
 "etc/hostapd-guest2.conf", "etc/hostapd-guest5.conf",
 "etc/router-mgmt/radio2.conf", "etc/router-mgmt/radio5.conf",
 "etc/router-mgmt/tailscale-prefs.json",
 "etc/udhcpd.conf", "etc/udhcpd-iot.conf", "etc/udhcpd-guest.conf",
 "etc/dnsmasq.conf", "etc/dnsmasq-policy.conf", "etc/dnsmasq-zones.conf",
 "etc/dnsmasq-upstream.conf", "etc/resolv.manual", "etc/cake.conf",
 "etc/hostname", "etc/timezone", "etc/ntp-management.conf",
 "etc/phoebus/gpio.conf", "etc/ppp/peers/wan", "etc/ppp/chap-secrets",
 "etc/ppp/pap-secrets",
 "run/router-mgmt/mgmtd/network-wan.json",
 "run/router-mgmt/mgmtd/network-wan-base",
 "run/router-mgmt/mgmtd/network-dns.json",
 "run/router-mgmt/mgmtd/network-ipv6.json",
 "run/router-mgmt/mgmtd/network-routes.json",
 "run/router-mgmt/mgmtd/network-sqm.json",
 "run/router-mgmt/mgmtd/policy.json",
 "run/router-mgmt/mgmtd/wireless/wifi-home.json",
 "run/router-mgmt/mgmtd/wireless/wifi-iot.json",
 "run/router-mgmt/mgmtd/wireless/wifi-guest.json",
 "run/router-mgmt/mgmtd/wireless/radio-r24.json",
 "run/router-mgmt/mgmtd/wireless/radio-r5.json",
 "run/router-mgmt/mgmtd/wireless/zone-home.json",
 "run/router-mgmt/mgmtd/wireless/zone-iot.json",
 "run/router-mgmt/mgmtd/wireless/zone-guest.json",
 "run/router-mgmt/mgmtd/vpn/wg0.json", "run/router-mgmt/mgmtd/vpn/wg0.conf",
 "run/router-mgmt/mgmtd/vpn/wg-ui0.json", "run/router-mgmt/mgmtd/vpn/wg-ui0.conf",
 "run/router-mgmt/mgmtd/vpn/wg-ui1.json", "run/router-mgmt/mgmtd/vpn/wg-ui1.conf",
 "run/router-mgmt/mgmtd/vpn/wg-ui2.json", "run/router-mgmt/mgmtd/vpn/wg-ui2.conf",
 "run/router-mgmt/mgmtd/vpn/wg-ui3.json", "run/router-mgmt/mgmtd/vpn/wg-ui3.conf",
 "run/router-mgmt/mgmtd/administration/system.json",
 "run/router-mgmt/mgmtd/administration/leds.json",
 "run/router-mgmt/mgmtd/administration/terminal.json",
 "run/router-mgmt/mgmtd/administration/service-ntpd.json",
 "run/router-mgmt/mgmtd/administration/service-kmsg-relay.json",
 "run/router-mgmt/mgmtd/administration/service-gpio-daemon.json",
 "etc/ppp-ui.options", "etc/dhcpcd-ui.conf", "etc/radvd-ui.conf",
 "etc/dropbear/dropbear_ecdsa_host_key",
 "run/router-mgmt/mgmtd/restore-wan-router.json",
 "run/router-mgmt/mgmtd/restore-dns-router.json",
 "run/router-mgmt/mgmtd/restore-ipv6-router.json",
 "run/router-mgmt/mgmtd/restore-routes-router.json",
 "run/router-mgmt/mgmtd/restore-sqm-router.json",
 "run/router-mgmt/mgmtd/restore-radio-r24.json",
 "run/router-mgmt/mgmtd/restore-radio-r5.json",
 "run/router-mgmt/mgmtd/restore-wifi-home.json",
 "run/router-mgmt/mgmtd/restore-wifi-iot.json",
 "run/router-mgmt/mgmtd/restore-wifi-guest.json",
 "run/router-mgmt/mgmtd/restore-zone-home.json",
 "run/router-mgmt/mgmtd/restore-zone-iot.json",
 "run/router-mgmt/mgmtd/restore-zone-guest.json",
 "run/router-mgmt/mgmtd/restore-services-ntpd.json",
 "run/router-mgmt/mgmtd/restore-services-kmsg-relay.json",
 "run/router-mgmt/mgmtd/restore-services-gpio-daemon.json",
 "run/router-mgmt/mgmtd/restore-leds-router.json",
 "run/router-mgmt/mgmtd/restore-accelerator-router.json",
 "run/router-mgmt/mgmtd/restore-tailscale-router.json",
 "etc/passwd", "etc/group", "etc/shadow", "etc/gshadow",
 "run/router-mgmt/mgmtd/settings-commit-id",
 "run/router-mgmt/mgmtd/wifi-commit-id",
 "run/router-mgmt/mgmtd/vpn/wg0.cached.conf",
 "run/router-mgmt/mgmtd/vpn/wg-ui0.cached.conf",
 "run/router-mgmt/mgmtd/vpn/wg-ui1.cached.conf",
 "run/router-mgmt/mgmtd/vpn/wg-ui2.cached.conf",
 "run/router-mgmt/mgmtd/vpn/wg-ui3.cached.conf",
 "run/router-mgmt/mgmtd/confirmed-offload-mode",
 "run/router-mgmt/tls/key.pem", "run/router-mgmt/tls/cert.pem",
 "run/router-mgmt/tls/address", "run/router-mgmt/tls/fingerprint",
 "run/router-mgmt/mgmtd/network-sqm-offload",
 "etc/phoebus/web-access.conf", "etc/phoebus/access-guard.json",
 "etc/ssh-policy.conf", "etc/ssh-enrollment.json",
 "etc/ssh-keys/admin/authorized_keys", "etc/ssh-keys/root/authorized_keys",
 "etc/adguard/enabled", "etc/adguard/memory", "etc/adguard/AdGuardHome.yaml",
 "etc/phoebus/confirmation-seconds",
 "run/router-mgmt/mgmtd/restore-performance-router.json",
 "run/router-mgmt/mgmtd/ipsec.json"
};
#define FILE_COUNT (sizeof(files) / sizeof(files[0]))
static size_t file_limit(unsigned index){
 return !strcmp(files[index],"etc/adguard/AdGuardHome.yaml")?1048576u:FILE_LIMIT;
}
struct entry { uint32_t length, mode; };
static int transfer(int fd, void *data, size_t length, int writing)
{
 unsigned char *p = data;
 while (length) {
  ssize_t n = writing ? write(fd,p,length) : read(fd,p,length);
  if (n < 0 && errno == EINTR) continue;
  if (n <= 0) { if (!n) errno = EIO; return -1; }
  p += n; length -= (size_t)n;
 }
 return 0;
}
/* Walk every parent with O_NOFOLLOW, also during restore. A base-image symlink
 * cannot redirect a saved secret or deletion outside the intended directory.
 */
static int parent(const char *root, const char *relative, int create, char leaf[NAME_MAX+1])
{
 char buffer[PATH_MAX];
 if (strlen(relative) >= sizeof(buffer)) return -1;
 strcpy(buffer,relative);
 int dir = open(root,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
 if (dir < 0) return -1;
 char *next, *part = strtok_r(buffer,"/",&next);
 while (part) {
  char *following = strtok_r(NULL,"/",&next);
  if (!following) {
   if (strlen(part)>NAME_MAX) {close(dir);return -1;}
   strcpy(leaf,part);return dir;
  }
    if (create) {
   int made = mkdirat(dir,part,0700);
   if ((made && errno!=EEXIST) || (!made && fsync(dir))) {close(dir);return -1;}
  }
  int child = openat(dir,part,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
  close(dir); if(child<0)return -1;dir=child;part=following;
 }
 close(dir);return -1;
}
static int store_directory(const char *root)
{
#ifndef CONFIG_STORE_TEST
 if (strcmp(root, "/")) { errno = EINVAL; return -1; }
#endif
 char leaf[NAME_MAX+1];
 int dir=parent(root,"data/config/confirmed.bin",1,leaf);
 if(dir<0)return -1;
 struct stat st; struct statfs fs;
 if(fstat(dir,&st)||!S_ISDIR(st.st_mode)||(st.st_mode&0077)||st.st_uid!=geteuid()||fstatfs(dir,&fs)) {close(dir);errno=EPERM;return -1;}
#ifndef CONFIG_STORE_TEST
 if((unsigned long)fs.f_type!=0x24051905) {close(dir);errno=EROFS;return -1;}
#endif
 return dir;
}
static int digest(const void *data,size_t length,unsigned char hash[32])
{
 unsigned n=0;
 return EVP_Digest(data,length,hash,&n,EVP_sha256(),NULL)&&n==32 ? 0:-1;
}
int config_store_save(const char *root)
{
 int dir=store_directory(root),lock=-1,fd=-1,rc=-1;
 unsigned char *data=NULL;
 int locked=0;
 if(dir<0)return -1;
 lock=openat(dir,"lock",O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
 if(lock<0||flock(lock,LOCK_EX|LOCK_NB))goto out;
 locked=1;
 data=calloc(1,STORE_LIMIT);if(!data)goto out;
 memcpy(data,"CFG1",4);uint32_t count=FILE_COUNT;memcpy(data+4,&count,4);
 size_t used=8;
 for(unsigned i=0;i<FILE_COUNT;i++) {
  struct entry e={ABSENT,0600};char leaf[NAME_MAX+1];struct stat st;
  int source=parent(root,files[i],0,leaf);
  if(source<0&&errno!=ENOENT)goto out;
  int input=source<0?-1:openat(source,leaf,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
  int error=errno;if(source>=0)close(source);
  if(input<0&&error!=ENOENT)goto out;
  if(input>=0) {
   if(fstat(input,&st)||!S_ISREG(st.st_mode)||st.st_size<0||(uint64_t)st.st_size>file_limit(i)||st.st_nlink!=1||st.st_uid!=geteuid()) {close(input);goto out;}
   e.length=(uint32_t)st.st_size;e.mode=(st.st_mode&0777)==0644?0644:0600;
  }
  size_t size=e.length==ABSENT?0:e.length;
  if(used>STORE_LIMIT-sizeof(e)-32 || size>STORE_LIMIT-used-sizeof(e)-32) {if(input>=0)close(input);goto out;}
  memcpy(data+used,&e,sizeof(e));used+=sizeof(e);
  if(input>=0) {
   unsigned char extra;
   int bad=transfer(input,data+used,size,0)||read(input,&extra,1)!=0;
   close(input);if(bad)goto out;
  }
  used+=size;
 }
 if(digest(data,used,data+used))goto out;
 used+=32;
 /* Identical confirmed state needs no replacement or new NAND data writes.
  * Still sync the directory to settle an earlier durability-uncertain rename. */
 int old=openat(dir,"confirmed.bin",O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
 if(old>=0) {
  struct stat st;int equal=!fstat(old,&st)&&S_ISREG(st.st_mode)&&
   st.st_uid==geteuid()&&!(st.st_mode&0077)&&st.st_size==(off_t)used;
  size_t offset=0;unsigned char chunk[4096];
  while(equal&&offset<used) {
   size_t n=used-offset;if(n>sizeof chunk)n=sizeof chunk;
   if(transfer(old,chunk,n,0)||memcmp(chunk,data+offset,n))equal=0;
   offset+=n;
  }
  close(old);
  if(equal){rc=fsync(dir)?-2:0;goto out;}
 }
 /* Only a private regular staging file may be replaced after a failed boot. */
 if(unlinkat(dir,"pending.bin",0)&&errno!=ENOENT)goto out;
 fd=openat(dir,"pending.bin",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
 if(fd<0||transfer(fd,data,used,1)||fsync(fd))goto out;
 int closing=fd;fd=-1;if(close(closing))goto out;
 if(renameat(dir,"pending.bin",dir,"confirmed.bin"))goto out;
 rc=fsync(dir)?-2:0;
out:
 if(data){OPENSSL_cleanse(data,STORE_LIMIT);free(data);}
 if(fd>=0)close(fd);
 if(rc==-1&&locked)unlinkat(dir,"pending.bin",0);
 if(lock>=0)close(lock);
 close(dir);
 return rc;
}
/* Read and validate the complete generation before using any entry. */
static int snapshot_load(int dir, unsigned char **output, size_t *size, uint32_t *count)
{
 int fd = openat(dir,"confirmed.bin",O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
 if (fd < 0) return errno == ENOENT ? 1 : -1;
 struct stat st;
 if (fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_size < 40 ||
     st.st_size > STORE_LIMIT || st.st_uid != geteuid() || (st.st_mode & 0077)) {
  close(fd);
  return -1;
 }
 *size = (size_t)st.st_size;
 unsigned char *data = malloc(*size);
 int failed = !data || transfer(fd,data,*size,0);
 close(fd);
 if (failed) { free(data); return -1; }
 unsigned char hash[32];
 memcpy(count,data+4,4);
 if (memcmp(data,"CFG1",4) || *count > FILE_COUNT ||
     digest(data,*size-32,hash) || CRYPTO_memcmp(hash,data+*size-32,32)) goto invalid;
 size_t offset = 8;
 for (unsigned i = 0; i < *count; i++) {
  struct entry entry;
  if (offset > *size-32-sizeof(entry)) goto invalid;
  memcpy(&entry,data+offset,sizeof(entry));
  offset += sizeof(entry);
  if (entry.mode != 0600 && entry.mode != 0644) goto invalid;
  if (entry.length != ABSENT) {
   if (entry.length > file_limit(i) || entry.length > *size-32-offset) goto invalid;
   offset += entry.length;
  }
 }
 if (offset != *size-32) goto invalid;
 *output = data;
 return 0;
invalid:
 OPENSSL_cleanse(data,*size);
 free(data);
 return -1;
}
int config_store_matches(const char *root, const char *relative, const char *value)
{
 int dir = store_directory(root);
 if (dir < 0) return -1;
 unsigned char *data = NULL;
 size_t size = 0;
 uint32_t count = 0;
 /* Also resolves a previous directory-sync uncertainty before acknowledging
  * the recovered transaction as committed within this boot.
  */
 int result = fsync(dir) ? -1 : snapshot_load(dir,&data,&size,&count);
 close(dir);
 if (result) return result == 1 ? 0 : -1;
 size_t offset = 8;
 result = 0;
 for (unsigned i = 0; i < count; i++) {
  struct entry entry;
  memcpy(&entry,data+offset,sizeof(entry));
  offset += sizeof(entry);
  if (!strcmp(files[i],relative) && entry.length != ABSENT &&
      entry.length == strlen(value) && !memcmp(data+offset,value,entry.length)) result = 1;
  if (entry.length != ABSENT) offset += entry.length;
 }
 OPENSSL_cleanse(data,size);
 free(data);
 return result;
}
/* A durable marker makes unconfirmed /etc writes recoverable after power loss.
 * Capture CLI edits before apply so rollback never restores stale web defaults. */
int config_store_end(const char *root)
{
 int d=store_directory(root);if(d<0)return -1;
 int rc=unlinkat(d,"pending",0);
 if(rc && errno==ENOENT)rc=0;
 if(!rc)rc=fsync(d);
 close(d);return rc;
}
int config_store_begin(const char *root)
{
 char marker[PATH_MAX];snprintf(marker,sizeof marker,"%s/run/persistent-config-v2",root);
 if(access(marker,F_OK))return 0;
 if(config_store_save(root))return -1;
 int d=store_directory(root);if(d<0)return -1;
 int f=openat(d,"pending",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
 if(f<0){close(d);return -1;}
 int rc=transfer(f,"pending\n",8,1)||fsync(f);
 int held=f;f=-1;if(close(held))rc=-1;
 if(!rc)rc=fsync(d);
 close(d);return rc;
}
int config_store_restore(const char *root)
{
 int dir = store_directory(root), result = -1;
 if (dir < 0) return -1;
 unsigned char *data = NULL;
 size_t size = 0;
 uint32_t count = 0;
 int recovery = faccessat(dir,"pending",F_OK,AT_SYMLINK_NOFOLLOW)==0;
 int loaded = snapshot_load(dir,&data,&size,&count);
 close(dir);
 if (loaded) return loaded == 1 && !recovery ? 0 : -1;
 size_t offset = 8;
 for (unsigned i = 0; i < count; i++) {
  struct entry entry;
  memcpy(&entry,data+offset,sizeof(entry));
  offset += sizeof(entry);
  /* Version 2 binds persistent /etc. Snapshot replay is only for RAM state;
   * never replace CLI edits with an older web confirmation. */
  char marker[PATH_MAX];
  snprintf(marker,sizeof(marker),"%s/run/persistent-config-v2",root);
  if (!recovery && (!strncmp(files[i],"etc/",4)||!strncmp(files[i],"run/router-mgmt/tls/",20)) && !access(marker,F_OK)) {
   if(entry.length!=ABSENT) offset+=entry.length;
   continue;
  }
  char leaf[NAME_MAX+1];
  int parentfd = parent(root,files[i],entry.length != ABSENT,leaf);
  if (parentfd < 0) {
   if (entry.length == ABSENT && errno == ENOENT) continue;
   goto out;
  }
  if (entry.length == ABSENT) {
   if (unlinkat(parentfd,leaf,0) && errno != ENOENT) { close(parentfd); goto out; }
  } else {
   /* Atomic recovery is restartable even if power fails during restoration. */
   struct stat existing;
   if (!fstatat(parentfd,leaf,&existing,AT_SYMLINK_NOFOLLOW)) {
    if (!S_ISREG(existing.st_mode) || existing.st_nlink!=1) {close(parentfd);goto out;}
   } else if(errno!=ENOENT) {close(parentfd);goto out;}
   const char *temporary=".config-restore";
   if (unlinkat(parentfd,temporary,0) && errno!=ENOENT) {close(parentfd);goto out;}
   int output = openat(parentfd,temporary,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,entry.mode);
   if (output < 0 || fchmod(output,entry.mode) || transfer(output,data+offset,entry.length,1) || fsync(output)) {
    if (output >= 0) close(output);
    close(parentfd);
    goto out;
   }
   if (close(output) || renameat(parentfd,temporary,parentfd,leaf)) { close(parentfd); goto out; }
   offset += entry.length;
  }
  if(fsync(parentfd)){close(parentfd);goto out;}
  close(parentfd);
 }
 result = recovery ? config_store_end(root) : 0;
out:
 OPENSSL_cleanse(data,size);
 free(data);
 return result;
}
