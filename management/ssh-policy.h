/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef PHOEBUS_MANAGEMENT_SSH_POLICY_H
#define PHOEBUS_MANAGEMENT_SSH_POLICY_H
/* Native SSH policy and metadata-only inventory. Included by administration.c. */
#include <signal.h>
#include <syslog.h>
struct ssh_policy { unsigned adminLifetime,adminIdle,rootLifetime,rootIdle; bool rootEnabled,adminTailscale,rootTailscale; };
static bool ssh_minutes(unsigned n) {return n==15||n==30||n==60||n==120;}
static int ssh_policy_load(struct ssh_policy *p) {
 *p=(struct ssh_policy){30,15,15,5,false,false,false};
 char text[256],extra;unsigned root,at,rt;
 if(settings_read_file("/etc/ssh-policy.conf",text,sizeof(text))<0)return errno==ENOENT?0:-1;
 if(sscanf(text,"%u %u %u %u %u %u %u %c",&p->adminLifetime,&p->adminIdle,&p->rootLifetime,&p->rootIdle,&root,&at,&rt,&extra)!=7||root>1||at>1||rt>1||!ssh_minutes(p->adminLifetime)||!ssh_minutes(p->rootLifetime)||p->adminIdle>120||p->rootIdle>120)return -1;
 p->rootEnabled=root;p->adminTailscale=at;p->rootTailscale=rt;return 0;
}
static int sshpolicy_read(const char *target,char *out,size_t cap) {
 struct ssh_policy p;if(strcmp(target,"router")||ssh_policy_load(&p))return -1;
 int n=snprintf(out,cap,"{\"adminLifetime\":%u,\"adminIdle\":%u,\"rootLifetime\":%u,\"rootIdle\":%u,\"rootEnabled\":%s,\"adminTailscale\":%s,\"rootTailscale\":%s,\"meshSupported\":true}",p.adminLifetime,p.adminIdle,p.rootLifetime,p.rootIdle,p.rootEnabled?"true":"false",p.adminTailscale?"true":"false",p.rootTailscale?"true":"false");return n<0||(size_t)n>=cap?-1:n;
}
static int sshpolicy_prepare(const struct json *j,int params,const char *target,const char *transaction) {
 const char *const fields[]={"adminLifetime","adminIdle","rootLifetime","rootIdle","rootEnabled","adminTailscale","rootTailscale"};
 struct ssh_policy p;char data[256];
 if(strcmp(target,"router")||json_keys(j,params,fields,7)||settings_integer(j,params,"adminLifetime",15,120,&p.adminLifetime)||!ssh_minutes(p.adminLifetime)||settings_integer(j,params,"rootLifetime",15,120,&p.rootLifetime)||!ssh_minutes(p.rootLifetime)||settings_integer(j,params,"adminIdle",0,120,&p.adminIdle)||settings_integer(j,params,"rootIdle",0,120,&p.rootIdle)||settings_boolean(j,params,"rootEnabled",&p.rootEnabled)||settings_boolean(j,params,"adminTailscale",&p.adminTailscale)||settings_boolean(j,params,"rootTailscale",&p.rootTailscale))return -1;
 int n=snprintf(data,sizeof(data),"%u %u %u %u %u %u %u\n",p.adminLifetime,p.adminIdle,p.rootLifetime,p.rootIdle,p.rootEnabled,p.adminTailscale,p.rootTailscale);
 return settings_put(transaction,"ssh-policy-new",data,(size_t)n,0600)||settings_snapshot_file(transaction,"ssh-policy-old","/etc/ssh-policy.conf");
}
static int sshpolicy_apply(const char *target,const char *transaction,bool rollback) {
 if(strcmp(target,"router"))return -1;
 if(rollback?settings_restore_file(transaction,"ssh-policy-old","/etc/ssh-policy.conf"):settings_install(transaction,"ssh-policy-new","/etc/ssh-policy.conf",0600))return -1;
 const char *const argv[]={"/bin/sh","/etc/s6/scripts/ssh-policy",NULL};return run(argv);
}
static int ssh_read_keys(const char *path,const char *account,char *out,size_t cap) {
 int fd=fixed_open(path,O_RDONLY|O_NONBLOCK,0);if(fd<0)return -1;
 struct stat st;uid_t allowed=!strcmp(account,"admin")?1000:0;
 if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_nlink!=1||(st.st_uid!=(mgmt_test?geteuid():0)&&st.st_uid!=allowed)||(st.st_mode&0022)||st.st_size<0||(uint64_t)st.st_size>=cap){close_fd(&fd);errno=EINVAL;return -1;}
 size_t used=0;while(used<(size_t)st.st_size){ssize_t n=read(fd,out+used,(size_t)st.st_size-used);if(n<0&&errno==EINTR)continue;if(n<=0){close_fd(&fd);return -1;}used+=(size_t)n;}close_fd(&fd);out[used]=0;return (int)used;
}
/* Match Dropbear's managed-first selection. An empty managed file is
 * authoritative. A legacy file may be owned by the account it grants. */
static int ssh_effective_keys(const char *account,char *out,size_t cap) {
 char path[128];
 if(strcmp(account,"admin")&&strcmp(account,"root"))return -1;
 snprintf(path,sizeof(path),"/etc/ssh-keys/%s/authorized_keys",account);
 int result=ssh_read_keys(path,account,out,cap);
 if(result>=0||errno!=ENOENT)return result;
 const char *legacy=!strcmp(account,"admin")?"/home/admin/.ssh/authorized_keys":"/root/.ssh/authorized_keys";
 return ssh_read_keys(legacy,account,out,cap);
}
static char *ssh_key_token(char *line) {
 char *p=line;unsigned fields=0;
 while(*p&&fields++<2){while(*p==' '||*p=='\t')p++;if(*p=='#'||!*p)return NULL;
  char *start=p;bool quoted=false,escaped=false;
  while(*p&&(quoted||(*p!=' '&&*p!='\t'))){if(escaped)escaped=false;else if(*p=='\\')escaped=true;else if(*p=='"')quoted=!quoted;p++;}
  size_t n=(size_t)(p-start);
  const char *algos[]={"ssh-ed25519","ssh-mldsa44-ed25519","ecdsa-sha2-nistp256","ecdsa-sha2-nistp384","ecdsa-sha2-nistp521","sk-ssh-ed25519@openssh.com","sk-ecdsa-sha2-nistp256@openssh.com"};
  for(unsigned k=0;k<sizeof(algos)/sizeof(algos[0]);k++)if(strlen(algos[k])==n&&!memcmp(start,algos[k],n))return start;
 }
 return NULL;
}
static int ssh_line_fingerprint(char *line,char fp[64]) {
 char *key=ssh_key_token(line);if(!key)return -1;char *encoded=key+strcspn(key," \t");size_t algo=(size_t)(encoded-key);while(*encoded==' '||*encoded=='\t')encoded++;
 size_t len=strcspn(encoded," \t\r");if(!len||len%4||len>8192)return -1;
 char base64[8193];memcpy(base64,encoded,len);base64[len]=0;unsigned char blob[6144],digest[32];int n=EVP_DecodeBlock(blob,(unsigned char*)base64,(int)len);if(n<4)return -1;
 if(base64[len-1]=='=')n--;
 if(len>1&&base64[len-2]=='=')n--;
 if(wire_u32(blob)!=algo||n<(int)(algo+4)||memcmp(blob+4,key,algo))return -1;
 unsigned dlen;if(!EVP_Digest(blob,(size_t)n,digest,&dlen,EVP_sha256(),NULL)||dlen!=32)return -1;
 strcpy(fp,"SHA256:");EVP_EncodeBlock((unsigned char*)fp+7,digest,32);fp[50]=0;return 0;
}
/* Record only a completed, local bridge observation at enrollment time.
 * Never infer ownership from a later lease or accept a browser-supplied MAC. */
static void ssh_source_mac(struct buffer *b) {
 char data[16384],*save;
 if(read_small("/proc/net/arp",data,sizeof(data))>0){
  for(char *line=strtok_r(data,"\n",&save);line;line=strtok_r(NULL,"\n",&save)){
   char ip[16],mac[18],dev[16];unsigned type,flags;
   if(sscanf(line,"%15s %x %x %17s %*s %15s",ip,&type,&flags,mac,dev)==5&&
      type==1&&(flags&2)&&!strcmp(dev,"br0")&&!strcmp(ip,access_source())&&settings_mac(mac)){
    buffer_string(b,mac);
    return;
   }
  }
 }
 buffer_printf(b,"null");
}
static void ssh_key_metadata(const char *account,const char *fp,struct buffer *b) {
 char text[16384],label[128]="",device[128]="",by[64]="",source[64]="",mac[18]="";uint64_t enrolled=0;
 struct json j;
 if(settings_read_file("/etc/ssh-enrollment.json",text,sizeof(text))>=0&&!json_parse(&j,text,strlen(text))&&j.t[0].type=='[') {
  for(int i=1;i<j.count;i=j.t[i].next){char a[16],f[64];if(settings_string(&j,i,"account",a,sizeof(a),true)<0||settings_string(&j,i,"fingerprint",f,sizeof(f),true)<0||strcmp(a,account)||strcmp(f,fp))continue;
   (void)settings_string(&j,i,"label",label,sizeof(label),false);(void)settings_string(&j,i,"deviceIdentity",device,sizeof(device),false);(void)settings_string(&j,i,"enrolledBy",by,sizeof(by),false);(void)settings_string(&j,i,"enrolledFrom",source,sizeof(source),false);(void)json_uint(&j,json_get(&j,i,"enrolledAt"),&enrolled);mac[0]=0;(void)settings_string(&j,i,"mac",mac,sizeof(mac),false);
  }
 }
 buffer_printf(b,",\"enrollmentLabel\":");if(*label)buffer_string(b,label);else buffer_printf(b,"null");
 buffer_printf(b,",\"enrolledBy\":");if(*by)buffer_string(b,by);else buffer_printf(b,"null");
 buffer_printf(b,",\"deviceIdentity\":");if(*device)buffer_string(b,device);else buffer_printf(b,"null");
 buffer_printf(b,",\"enrolledFrom\":");if(*source)buffer_string(b,source);else buffer_printf(b,"null");
 buffer_printf(b,",\"enrolledAt\":");if(enrolled)buffer_printf(b,"%llu",(unsigned long long)enrolled);else buffer_printf(b,"null");buffer_printf(b,",\"mac\":");if(settings_mac(mac))buffer_string(b,mac);else buffer_printf(b,"null");
}
static int ssh_key_inventory(const char *target,char *out,size_t cap) {
 if(strcmp(target,"admin")&&strcmp(target,"root")&&strcmp(target,"all")&&*target)return -1;
 struct buffer b;buffer_init(&b,out,cap);buffer_printf(&b,"{\"keys\":[");bool first=true;
 const char *accounts[]={"admin","root"};
 for(unsigned a=0;a<2;a++) {
  if(*target&&strcmp(target,"all")&&strcmp(target,accounts[a]))continue;
  char text[16384];
  if(ssh_effective_keys(accounts[a],text,sizeof(text))<0)continue;
  char *save;unsigned line_no=0;
  for(char *line=strtok_r(text,"\n",&save);line;line=strtok_r(NULL,"\n",&save)) {
   line_no++;char *key=ssh_key_token(line);if(!key)continue;
   char *encoded=strchr(key,' ');if(!encoded)continue;*encoded++=0;while(*encoded==' ')encoded++;
   size_t len=strcspn(encoded," \t\r");if(!len||len>8192||len%4)continue;
   char label[128]="Unlabeled key";const char *comment=encoded+len;while(*comment==' '||*comment=='\t')comment++;if(*comment)snprintf(label,sizeof(label),"%.127s",comment);
   encoded[len]=0;unsigned char decoded[6144],digest[32];int n=EVP_DecodeBlock(decoded,(unsigned char*)encoded,(int)len);if(n<4)continue;
   if(encoded[len-1]=='=')n--;
   if(len>1&&encoded[len-2]=='=')n--;
   if(wire_u32(decoded)!=strlen(key)||n<(int)(4+strlen(key))||memcmp(decoded+4,key,strlen(key)))continue;
   unsigned dlen;if(!EVP_Digest(decoded,(size_t)n,digest,&dlen,EVP_sha256(),NULL)||dlen!=32)continue;
   char fp[64]="SHA256:",id[96];EVP_EncodeBlock((unsigned char*)fp+7,digest,32);fp[50]=0;snprintf(id,sizeof(id),"%s-%u-%s",accounts[a],line_no,fp+7);
   buffer_printf(&b,"%s{\"id\":",first?"":",");buffer_string(&b,id);buffer_printf(&b,",\"label\":");buffer_string(&b,label);buffer_printf(&b,",\"account\":");buffer_string(&b,accounts[a]);buffer_printf(&b,",\"algorithm\":");buffer_string(&b,key);buffer_printf(&b,",\"fingerprint\":");buffer_string(&b,fp);buffer_printf(&b,",\"compactFingerprint\":\"SHA256:%.5s…\",\"authorization\":\"Persistent\"",fp+7);ssh_key_metadata(accounts[a],fp,&b);buffer_printf(&b,"}");first=false;
  }
 }
 if(!*target||!strcmp(target,"all")||!strcmp(target,"admin"))for(unsigned slot=0;slot<4;slot++){
  char id[16],entry[1024],fp[64];bool enabled;snprintf(id,sizeof(id),"ssh-lease%u",slot);struct json j;
  if(lease_read(id,entry,sizeof(entry))<0||json_parse(&j,entry,strlen(entry))||settings_boolean(&j,0,"enabled",&enabled)||!enabled||settings_string(&j,0,"fingerprint",fp,sizeof(fp),true)<0)continue;
  char algo[48]="ssh-ed25519";if(json_get(&j,0,"algorithm")>=0&&settings_string(&j,0,"algorithm",algo,sizeof(algo),true)<0)continue;
  uint64_t expires=0;(void)json_uint(&j,json_get(&j,0,"until"),&expires);
  buffer_printf(&b,"%s{\"id\":",first?"":",");buffer_string(&b,id);buffer_printf(&b,",\"label\":\"Time-limited key grant\",\"account\":\"admin\",\"algorithm\":");buffer_string(&b,algo);buffer_printf(&b,",\"fingerprint\":");buffer_string(&b,fp);buffer_printf(&b,",\"compactFingerprint\":\"SHA256:%.5s…\",\"authorization\":\"Time-limited grant\",\"grantExpires\":%llu,\"enrolledBy\":null,\"enrolledAt\":null,\"deviceIdentity\":null,\"mac\":null}",fp+7,(unsigned long long)expires);first=false;
 }
 buffer_printf(&b,"]}");return b.failed?-1:(int)b.used;
}
static int ssh_session_inventory(const char *terminate,char *out,size_t cap) {
 char path[768];path_name(path,sizeof(path),"/run/ssh/sessions");DIR *d=opendir(path);struct buffer b;buffer_init(&b,out,cap);buffer_printf(&b,"{\"sessions\":[");bool first=true,found=false;struct dirent *e;unsigned count=0;
 while(d&&(e=readdir(d))&&count<128) {
  if(!*e->d_name||strspn(e->d_name,"0123456789")!=strlen(e->d_name))continue;
  char file[256],text[768],account[16],source[64],network[16],fp[160],extra;long pid;unsigned long start,last,expiry,idle;
  snprintf(file,sizeof(file),"/run/ssh/sessions/%.20s",e->d_name);if(settings_read_file(file,text,sizeof(text))<0||sscanf(text,"%ld %lu %lu %lu %lu %15s %63s %15s %159s %c",&pid,&start,&last,&expiry,&idle,account,source,network,fp,&extra)!=9||pid<=1||pid>4194304)continue;
  if(strcmp(account,"admin")&&strcmp(account,"root"))continue;
  if(!mgmt_test) {char proc[80],comm[64];snprintf(proc,sizeof(proc),"/proc/%ld/comm",pid);if(read_small(proc,comm,sizeof(comm))<0||strncmp(comm,"dropbear",8))continue;}
  count++;
  if(terminate&&*terminate) {
   char id[64];snprintf(id,sizeof(id),"%ld-%lu",pid,start);if(strcmp(terminate,id))continue;
   if(!mgmt_test&&kill((pid_t)pid,SIGTERM))continue;
   if(!mgmt_test)syslog(LOG_NOTICE,"router-event ssh-revoked %s %s session %s",source,account,fp);
   found=true;break;
  }
  buffer_printf(&b,"%s{\"id\":\"%ld-%lu\",\"account\":",first?"":",",pid,start);buffer_string(&b,account);buffer_printf(&b,",\"source\":");buffer_string(&b,source);buffer_printf(&b,",\"network\":");buffer_string(&b,network);buffer_printf(&b,",\"fingerprint\":");buffer_string(&b,fp);buffer_printf(&b,",\"method\":\"%s\",\"started\":%lu,\"lastActivity\":%lu,\"expires\":%lu,\"idleMinutes\":%lu,\"device\":null}",strcmp(fp,"unavailable")?"SSH key":"Password",start,last,expiry,idle);first=false;
 }
 if(d)closedir(d);
 if(terminate&&*terminate){if(!found)return -1;int n=snprintf(out,cap,"{\"terminated\":true}");return n<0||(size_t)n>=cap?-1:n;}
 buffer_printf(&b,"]}");return b.failed?-1:(int)b.used;
}
static int ssh_diagnostic(const char *tool,const char *target,char *out,size_t cap) {
 if(!strcmp(tool,"sshkeys"))return ssh_key_inventory(target,out,cap);
 if(!strcmp(tool,"sshsessions")&&!*target)return ssh_session_inventory(NULL,out,cap);
 if(!strcmp(tool,"sshterminate")&&*target&&strlen(target)<=40&&strchr(target,'-')&&strspn(target,"0123456789-")==strlen(target))return ssh_session_inventory(target,out,cap);
 return -1;
}

static int sshkey_read(const char *target,char *out,size_t cap) {return ssh_key_inventory(target,out,cap);}
static void ssh_managed_path(const char *account,char path[128]) {snprintf(path,128,"/etc/ssh-keys/%s/authorized_keys",account);}
static int ssh_key_directories(const char *account) {
 const char *dirs[]={"/etc/ssh-keys",NULL};char account_path[128],full[768];snprintf(account_path,sizeof(account_path),"/etc/ssh-keys/%s",account);
 for(unsigned i=0;i<2;i++){const char *p=i?account_path:dirs[0];path_name(full,sizeof(full),p);if(mkdir(full,0755)&&errno!=EEXIST)return -1;int fd=fixed_open(p,O_RDONLY|O_DIRECTORY,0);struct stat st;bool safe=fd>=0&&!fstat(fd,&st)&&st.st_uid==(mgmt_test?geteuid():0)&&!(st.st_mode&0022);close_fd(&fd);if(!safe)return -1;}return 0;
}
static int sshkey_prepare(const struct json *j,int params,const char *target,const char *transaction) {
 if(strcmp(target,"admin")&&strcmp(target,"root"))return -1;
 const char *const fields[]={"action","publicKey","label","deviceIdentity","fingerprint"};
 char action[16],publickey[3072]="",label[128]="",device[128]="",expected[64]="",canonical[3072],fp[64],path[128],old[16384]="",candidate[16384],metadata[16384]="",newmeta[16384];
 const char *present[5];size_t present_count=0;for(unsigned i=0;i<5;i++)if(json_get(j,params,fields[i])>=0)present[present_count++]=fields[i];
 if(json_keys(j,params,present,present_count)||settings_string(j,params,"action",action,sizeof(action),true)<0||settings_string(j,params,"publicKey",publickey,sizeof(publickey),false)<0||settings_string(j,params,"label",label,sizeof(label),false)<0||settings_string(j,params,"deviceIdentity",device,sizeof(device),false)<0||settings_string(j,params,"fingerprint",expected,sizeof(expected),false)<0||ssh_key_directories(target))return -1;
 ssh_managed_path(target,path);
 if(ssh_effective_keys(target,old,sizeof(old))<0&&errno!=ENOENT)return -1;
 bool enroll=!strcmp(action,"enroll");if(!enroll&&strcmp(action,"revoke"))return -1;
 if(enroll){if(!*label||strchr(label,'\n')||strchr(device,'\n')||validate_public_key(publickey,canonical,sizeof(canonical),fp)<0)return -1;}
 else {if(strlen(expected)!=50||strncmp(expected,"SHA256:",7))return -1;strcpy(fp,expected);}
 /* Preserve unrelated original key lines/options verbatim; matching uses full fingerprint. */
 struct buffer keys;buffer_init(&keys,candidate,sizeof(candidate));bool matched=false;char scan[16384];strcpy(scan,old);char *save;
 for(char *line=strtok_r(scan,"\n",&save);line;line=strtok_r(NULL,"\n",&save)){
  char existing[64];bool same=ssh_line_fingerprint(line,existing)>=0&&!strcmp(existing,fp);
  if(same){matched=true;if(!enroll)continue;}
  buffer_printf(&keys,"%s\n",line);
 }
 if(enroll&&!matched)buffer_printf(&keys,"%s",canonical);
 if(!enroll&&!matched)return -1;
 if(keys.failed)return -1;
 /* This is the current inventory, not the journal. Compact older files
  * on mutation so repeated enrollment cannot consume the revocation budget. */
 if(settings_read_file("/etc/ssh-enrollment.json",metadata,sizeof(metadata))<0&&errno!=ENOENT)return -1;
 if(!*metadata)strcpy(metadata,"[]");
 struct json previous;
 if(json_parse(&previous,metadata,strlen(metadata))||previous.t[0].type!='[')return -1;
 struct buffer meta;
 buffer_init(&meta,newmeta,sizeof(newmeta));
 buffer_printf(&meta,"[");
 bool comma=false;
 for(int i=1;i<previous.count;i=previous.t[i].next){
  char a[16],f[64];
  if(settings_string(&previous,i,"account",a,sizeof(a),true)<0 ||
     settings_string(&previous,i,"fingerprint",f,sizeof(f),true)<0)return -1;
  if(!strcmp(a,target)&&!strcmp(f,fp))continue;
  bool superseded=false;
  for(int k=previous.t[i].next;k<previous.count;k=previous.t[k].next){
   char other[16],digest[64];
   if(settings_string(&previous,k,"account",other,sizeof(other),true)<0 ||
      settings_string(&previous,k,"fingerprint",digest,sizeof(digest),true)<0)return -1;
   if(!strcmp(a,other)&&!strcmp(f,digest)){superseded=true;break;}
  }
  bool revoked=false;
  if(json_get(&previous,i,"revoked")>=0&&settings_boolean(&previous,i,"revoked",&revoked))return -1;
  if(superseded||revoked)continue;
  buffer_printf(&meta,"%s%.*s",comma?",":"",previous.t[i].end-previous.t[i].start,
                metadata+previous.t[i].start);
  comma=true;
 }
 if(enroll){
  buffer_printf(&meta,"%s{\"account\":",comma?",":"");buffer_string(&meta,target);
  buffer_printf(&meta,",\"fingerprint\":");buffer_string(&meta,fp);
  buffer_printf(&meta,",\"label\":");buffer_string(&meta,label);
  buffer_printf(&meta,",\"deviceIdentity\":");buffer_string(&meta,device);
  buffer_printf(&meta,",\"enrolledBy\":\"admin\",\"enrolledFrom\":");buffer_string(&meta,access_source());
  buffer_printf(&meta,",\"enrolledAt\":%llu,\"revoked\":false,\"mac\":",(unsigned long long)time(NULL));
  ssh_source_mac(&meta);
  buffer_printf(&meta,"}");
 }
 buffer_printf(&meta,"]");
 if(meta.failed)return -1;
 char event[256];snprintf(event,sizeof(event),"router-event %s %s %s publickey %s",enroll?"ssh-enrolled":"ssh-revoked",access_source(),target,fp);
 return settings_put(transaction,"ssh-key-event",event,strlen(event),0600)||settings_put(transaction,"ssh-keys-new",candidate,keys.used,0644)||settings_put(transaction,"ssh-metadata-new",newmeta,meta.used,0600)||settings_snapshot_file(transaction,"ssh-keys-old",path)||settings_snapshot_file(transaction,"ssh-metadata-old","/etc/ssh-enrollment.json");
}
static int sshkey_apply(const char *target,const char *transaction,bool rollback) {
 if(strcmp(target,"admin")&&strcmp(target,"root"))return -1;
 char path[128];ssh_managed_path(target,path);
 if(rollback)return settings_restore_file(transaction,"ssh-keys-old",path)||settings_restore_file(transaction,"ssh-metadata-old","/etc/ssh-enrollment.json");
 if(settings_install(transaction,"ssh-keys-new",path,0644)||settings_install(transaction,"ssh-metadata-new","/etc/ssh-enrollment.json",0600))return -1;
 char event[256];if(settings_get(transaction,"ssh-key-event",event,sizeof(event))<0)return -1;
 if(!mgmt_test)syslog(LOG_NOTICE,"%s",event);
 return 0;
}

#endif
