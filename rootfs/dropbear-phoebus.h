/* SPDX-License-Identifier: MIT */
/* Included by svr-session.c. Policy is trusted root-owned data, never shell. */
#include <sys/stat.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <sys/un.h>
static time_t ph_started, ph_activity, ph_written;
static unsigned ph_lifetime=30, ph_idle=15;
static int ph_tail;
static time_t ph_block_checked=-1;
static int ph_block_state;
static char ph_fingerprint[160]="unavailable";
static char ph_source[INET6_ADDRSTRLEN]="unavailable";
void phoebus_ssh_pubkey(const char *fingerprint) {
 snprintf(ph_fingerprint,sizeof(ph_fingerprint),"%s",fingerprint);
}
static int ph_policy(unsigned *am,unsigned *ai,unsigned *rm,unsigned *ri,unsigned *root,unsigned *at,unsigned *rt) {
 int fd=open("/etc/ssh-policy.conf",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
 if(fd<0) return -1;
 struct stat st;
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid||(st.st_mode&0077)||st.st_size>256){close(fd);return -1;}
 FILE *f=fdopen(fd,"r");if(!f){close(fd);return -1;}
 char extra;int n=fscanf(f,"%u %u %u %u %u %u %u %c",am,ai,rm,ri,root,at,rt,&extra);fclose(f);
 if(n!=7||*root>1||*at>1||*rt>1)return -1;
 unsigned v[]={*am,*rm};for(unsigned i=0;i<2;i++)if(v[i]!=15&&v[i]!=30&&v[i]!=60&&v[i]!=120)return -1;
 return (*ai<=120&&*ri<=120)?0:-1;
}
static void ph_path(char *p,size_t cap) {snprintf(p,cap,"/run/ssh/sessions/%ld",(long)getpid());}
static void ph_record(void) {
 char path[128],tmp[140];ph_path(path,sizeof(path));snprintf(tmp,sizeof(tmp),"%s.new",path);
 int fd=open(tmp,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW|O_CLOEXEC,0600);if(fd<0)return;
 dprintf(fd,"%ld %lu %lu %lu %lu %s %s %s %s\n",(long)getpid(),(unsigned long)ph_started,(unsigned long)ph_activity,(unsigned long)(ph_started+ph_lifetime*60),(unsigned long)ph_idle,ses.authstate.pw_name,ph_source,ph_tail?"Tailscale":"LAN",ph_fingerprint);
 close(fd);rename(tmp,path);ph_written=monotonic_now();
}
static int ph_blocked(void);
void phoebus_ssh_authenticated(void) {
 unsigned am=30,ai=15,rm=15,ri=5,root=0,at=0,rt=0;
 int configured=!ph_policy(&am,&ai,&rm,&ri,&root,&at,&rt);
 if(!configured){am=30;ai=15;rm=15;ri=5;root=at=rt=0;}
 struct sockaddr_storage ss;socklen_t sl=sizeof(ss);
 if(!getpeername(ses.sock_in,(struct sockaddr*)&ss,&sl)) {
  if(ss.ss_family==AF_INET) {struct sockaddr_in *a=(void*)&ss;uint32_t ip=ntohl(a->sin_addr.s_addr);inet_ntop(AF_INET,&a->sin_addr,ph_source,sizeof(ph_source));ph_tail=(ip&0xffc00000U)==0x64400000U;}
  else if(ss.ss_family==AF_INET6) {struct sockaddr_in6 *a=(void*)&ss;const unsigned char *b=a->sin6_addr.s6_addr;
   if(IN6_IS_ADDR_V4MAPPED(&a->sin6_addr)){uint32_t ip;memcpy(&ip,b+12,4);ip=ntohl(ip);inet_ntop(AF_INET,b+12,ph_source,sizeof(ph_source));ph_tail=(ip&0xffc00000U)==0x64400000U;}
   else {inet_ntop(AF_INET6,&a->sin6_addr,ph_source,sizeof(ph_source));ph_tail=b[0]==0xfd&&b[1]==0x7a&&b[2]==0x11&&b[3]==0x5c&&b[4]==0xa1&&b[5]==0xe0;}
  }
 }
 int isroot=ses.authstate.pw_uid==0;
 if(strcmp(ses.authstate.pw_name,"admin")&& !isroot)dropbear_exit("SSH account policy denied");
 if(isroot&&(!configured||!root||!strcmp(ph_fingerprint,"unavailable")))dropbear_exit("Root SSH requires explicit policy and root authorized key");
 if(ph_tail&&(!configured||!(isroot?rt:at)))dropbear_exit("SSH disabled from Tailscale for this account");
 ph_lifetime=isroot?rm:am;ph_idle=isroot?ri:ai;
 ph_started=ph_activity=monotonic_now();
 if(ph_blocked())dropbear_exit("SSH source temporarily blocked or quarantined");
 ph_record();
 dropbear_log(LOG_NOTICE,"router-event ssh-success %s %s %s %s %s",ph_source,ses.authstate.pw_name,strcmp(ph_fingerprint,"unavailable")?"publickey":"pwd",ph_fingerprint,ph_tail?"Tailscale":"LAN");
}
void phoebus_ssh_activity(void) {if(ph_started)ph_activity=monotonic_now();}
static int ph_blocked(void) {
 time_t tick=monotonic_now();if(ph_block_checked==tick)return ph_block_state;ph_block_checked=tick;ph_block_state=0;
 unsigned char address[16];if(inet_pton(strchr(ph_source,':')?AF_INET6:AF_INET,ph_source,address)!=1)return 0;
 char path[160];snprintf(path,sizeof(path),"/run/access-guard/blocked/%s",ph_source);
 int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);if(fd<0)return 0;
 struct stat st;char value[32];ssize_t n;
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid||(st.st_mode&0022)||st.st_size>31){close(fd);return 0;}
 n=read(fd,value,sizeof(value)-1);close(fd);if(n<=0)return 0;value[n]=0;
 if(value[0]<'0'||value[0]>'9')return 0;
 char *end;errno=0;unsigned long long expires=strtoull(value,&end,10);if(errno||end==value||(*end&&strcmp(end,"\n")))return 0;
 struct timespec now;if(clock_gettime(CLOCK_BOOTTIME,&now))return 0;
 ph_block_state=expires==0||expires>(unsigned long long)now.tv_sec;return ph_block_state;
}
void phoebus_ssh_tick(void) {
 if(!ph_started)return;
 time_t now=monotonic_now();
 if(ph_blocked())dropbear_close("SSH source temporarily blocked or quarantined");
 if(now-ph_started>=(time_t)ph_lifetime*60){dropbear_log(LOG_NOTICE,"router-event ssh-expiry %s %s session %s",ph_source,ses.authstate.pw_name,ph_fingerprint);dropbear_close("SSH absolute session lifetime expired");}
 if(ph_idle&&now-ph_activity>=(time_t)ph_idle*60){dropbear_log(LOG_NOTICE,"router-event ssh-expiry %s %s idle %s",ph_source,ses.authstate.pw_name,ph_fingerprint);dropbear_close("SSH idle session timeout");}
 if(now-ph_written>=2)ph_record();
}
void phoebus_ssh_cleanup(void) {if(ph_started){char path[128];ph_path(path,sizeof(path));unlink(path);}}

void phoebus_ssh_failure(const char *method,const char *fp) {
 char *host=NULL;get_socket_address(ses.sock_in,NULL,NULL,&host,NULL,0);
 if(host&&geteuid()==0){
  unsigned char ip[16];int family=strchr(host,':')?AF_INET6:AF_INET;
  if(inet_pton(family,host,ip)==1){
   int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
   if(fd>=0){struct sockaddr_un peer;memset(&peer,0,sizeof(peer));peer.sun_family=AF_UNIX;strcpy(peer.sun_path,"/run/access-guard/event");char event[80];int n=snprintf(event,sizeof(event),"failure %s",host);if(n>0&&(size_t)n<sizeof(event))sendto(fd,event,(size_t)n,MSG_DONTWAIT|MSG_NOSIGNAL,(struct sockaddr*)&peer,sizeof(peer));close(fd);}
  }
 }
 const char *account=ses.authstate.pw_name;
 if(!account||(strcmp(account,"admin")&&strcmp(account,"root")))account="unavailable";
 dropbear_log(LOG_WARNING,"router-event ssh-failure %s %s %s %s",host?host:"unavailable",account,!strcmp(method,"password")?"pwd":method,fp);m_free(host);
}
