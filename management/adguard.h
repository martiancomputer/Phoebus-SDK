/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MGMT_ADGUARD_H
#define MGMT_ADGUARD_H
/* Included by administration.c: keep the engine's API private to the broker.
 * No browser-provided URL, port, HTTP header or shell command is accepted. */
#include "platform.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <unistd.h>
#define AGH_CONFIG "/etc/adguard/AdGuardHome.yaml"
#define AGH_ENABLED "/etc/adguard/enabled"
#define AGH_MEMORY "/etc/adguard/memory"
#define AGH_SNAPSHOT_MAX (1024U*1024U)
struct agh_endpoint { const char *name, *get, *post; };
static const struct agh_endpoint agh_endpoints[] = {
 {"status","/status",NULL}, {"dns","/dns_info","/dns_config"},
 {"protection","/status","/protection"},
 {"filters","/filtering/status","/filtering/config"},
 {"filter-add","/filtering/status","/filtering/add_url"},
 {"filter-remove","/filtering/status","/filtering/remove_url"},
 {"filter-set","/filtering/status","/filtering/set_url"},
 {"rules","/filtering/status","/filtering/set_rules"},
 {"rewrites","/rewrite/list",NULL},
 {"rewrite-add","/rewrite/list","/rewrite/add"},
 {"rewrite-delete","/rewrite/list","/rewrite/delete"},
 {"clients","/clients",NULL}, {"client-add","/clients","/clients/add"},
 {"client-update","/clients","/clients/update"},
 {"client-delete","/clients","/clients/delete"},
 {"querylog","/querylog?limit=10",NULL},
 {"querylog-config","/querylog/config","/querylog/config/update"},
 {"stats","/stats",NULL}, {"stats-config","/stats/config","/stats/config/update"},
 {"schedule","/blocked_services/get","/blocked_services/update"},
 {"access","/access/list","/access/set"},
 {"safesearch","/safesearch/status","/safesearch/settings"},
 {"dhcp","/dhcp/status",NULL}
};
static const struct agh_endpoint *agh_endpoint(const char *name) {
 for(size_t i=0;i<sizeof(agh_endpoints)/sizeof(*agh_endpoints);i++)
  if(!strcmp(name,agh_endpoints[i].name))return &agh_endpoints[i];
 return NULL;
}
/* Verify the connected server-side socket belongs to root before transmitting
 * API bodies. This also rejects an unprivileged process that squats port 3001
 * while the supervised engine is stopped. TCP has no SO_PEERCRED equivalent. */
static bool agh_root_peer(int fd) {
 struct sockaddr_in local; socklen_t size=sizeof(local);
 if(getsockname(fd,(struct sockaddr*)&local,&size)||size!=sizeof(local))return false;
 FILE *table=fopen("/proc/net/tcp","re");if(!table)return false;
 char line[512];bool allowed=false;
 while(fgets(line,sizeof(line),table)){
  unsigned la,lp,ra,rp,state,uid;
  if(sscanf(line," %*u: %x:%x %x:%x %x %*s %*s %*s %u",&la,&lp,&ra,&rp,&state,&uid)==6 &&
     la==htonl(INADDR_LOOPBACK)&&lp==3001&&ra==local.sin_addr.s_addr&&
     rp==ntohs(local.sin_port)&&state==1&&uid==0){allowed=true;break;}
 }
 fclose(table);return allowed;
}
/* One bounded HTTP/1.0 exchange, no redirects or chunked responses. Local API
 * is restricted to root by fail-closed mangle OUTPUT owner filtering installed
 * before the engine starts. mgmtd enforces browser authentication. */
static int agh_http(const char *path,const char *body,char *out,size_t cap) {
 if(mgmt_test || cap<2)return -1;
 int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
 if(fd<0)return -1;
 struct sockaddr_in address={.sin_family=AF_INET,.sin_port=htons(3001)};
 address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
 char request[7600],response[SETTINGS_RESULT_MAX+1024];
 const char *method=!body?"GET":
  (!strcmp(path,"/querylog/config/update")||!strcmp(path,"/stats/config/update")||
   !strcmp(path,"/blocked_services/update")||!strcmp(path,"/safesearch/settings"))?"PUT":"POST";
 int n=snprintf(request,sizeof(request),"%s /control%s HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",method,path,body?strlen(body):0,body?body:"");
 if(n<0||(size_t)n>=sizeof(request)){close(fd);return -1;}
 uint64_t end=boottime_ms()+1200;
 size_t sent=0,used=0;
 if(connect(fd,(struct sockaddr*)&address,sizeof(address))&&errno!=EINPROGRESS)goto fail;
 while(sent<(size_t)n){
  if(boottime_ms()>=end)goto fail;
  struct pollfd p={.fd=fd,.events=POLLOUT};
  int ready=poll(&p,1,100);
  if(ready<0){if(errno==EINTR)continue;goto fail;}
  if(!ready)continue;
  if(!sent){
   int error=0;socklen_t error_size=sizeof(error);
   if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&error_size)||error||!agh_root_peer(fd))goto fail;
  }
  ssize_t x=send(fd,request+sent,(size_t)n-sent,MSG_NOSIGNAL);
  if(x<0){if(errno==EAGAIN||errno==EINTR)continue;goto fail;}
  if(!x)goto fail;
  sent+=(size_t)x;
 }
 for(;;){
  if(used==sizeof(response)-1){close(fd);return -2;}
  if(boottime_ms()>=end)goto fail;
  struct pollfd p={.fd=fd,.events=POLLIN};
  int ready=poll(&p,1,100);
  if(ready<0){if(errno==EINTR)continue;goto fail;}
  if(!ready)continue;
  ssize_t x=recv(fd,response+used,sizeof(response)-1-used,0);
  if(x<0){if(errno==EAGAIN||errno==EINTR)continue;goto fail;}
  if(!x)break;
  used+=(size_t)x;
 }
 close(fd);response[used]=0;
 unsigned status=0;
 if(sscanf(response,"HTTP/%*u.%*u %u",&status)!=1||status<200||status>=300)return -1;
 char *data=strstr(response,"\r\n\r\n");
 if(!data||strcasestr(response,"Transfer-Encoding: chunked"))return -1;
 data+=4;
 size_t length=used-(size_t)(data-response);
 if(length>=cap)return -2;
 if(!length||body){strcpy(out,"{}");return 2;}
 struct json json;
 if(json_parse(&json,data,length))return -1;
 memcpy(out,data,length+1);return (int)length;
fail:close(fd);return -1;
}
static bool agh_installed(void){
 char binary[768];path_name(binary,sizeof(binary),"/usr/sbin/AdGuardHome");
 if(!access(binary,X_OK))return true;
 path_name(binary,sizeof(binary),"/usr/local/share/adguard/engine.sqfs");
 struct stat st;
 return !stat(binary,&st)&&S_ISREG(st.st_mode)&&st.st_size>0&&st.st_size<=24*1024*1024;
}
static int adguard_read(const char *target,char *out,size_t cap) {
 if(strcmp(target,"router"))return -1;
 char enabled[16]="",memory[16]="";
 settings_read_file(AGH_ENABLED,enabled,sizeof(enabled));
 settings_read_file(AGH_MEMORY,memory,sizeof(memory));
 /* Do not read or expose the credential-bearing YAML through the UI. */
 int fd=fixed_open(AGH_CONFIG,O_RDONLY,0);
 struct stat config_stat;
 unsigned long long config_bytes=fd>=0&&!fstat(fd,&config_stat)&&config_stat.st_size>=0?(unsigned long long)config_stat.st_size:0;
 bool configured=fd>=0;close_fd(&fd);
 int n=snprintf(out,cap,"{\"enabled\":%s,\"installed\":%s,\"configured\":%s,\"memoryMiB\":%u,\"version\":\"v1.0.2\",\"dnsOwner\":\"dnsmasq\",\"dhcpOwner\":\"udhcpd\",\"configBytes\":%llu,\"nativeEditLimitBytes\":%u}",enabled[0]=='1'?"true":"false",agh_installed()?"true":"false",configured?"true":"false",(unsigned)strtoul(memory,NULL,10),config_bytes,AGH_SNAPSHOT_MAX);
 return n<0||(size_t)n>=cap?-1:n;
}
static int agh_snapshot(const char *transaction) {
 int fd=fixed_open(AGH_CONFIG,O_RDONLY,0);struct stat st;
 if(fd<0)return errno==ENOENT?settings_snapshot_file(transaction,"agh-config-old",AGH_CONFIG):-1;
 int status=fstat(fd,&st);close_fd(&fd);
 if(status||!S_ISREG(st.st_mode)||st.st_uid!=(mgmt_test?geteuid():0)||
    (st.st_mode&0077)||st.st_size<0||(uint64_t)st.st_size>AGH_SNAPSHOT_MAX)return -1;
 if(st.st_size<=SETTINGS_FILE_MAX)return settings_snapshot_file(transaction,"agh-config-old",AGH_CONFIG);
 char *data=calloc(1,AGH_SNAPSHOT_MAX+1);if(!data)return -1;
 int count=settings_read_file(AGH_CONFIG,data,AGH_SNAPSHOT_MAX+1);
 int result=count<0?-1:settings_put(transaction,"agh-config-large",data,(size_t)count,0600);
 explicit_bzero(data,AGH_SNAPSHOT_MAX+1);free(data);return result;
}
static int agh_restore(const char *transaction) {
 char *data=calloc(1,AGH_SNAPSHOT_MAX+1);if(!data)return -1;
 int count=settings_get(transaction,"agh-config-large",data,AGH_SNAPSHOT_MAX+1);
 int result;
 if(count<0)result=errno==ENOENT?settings_restore_file(transaction,"agh-config-old",AGH_CONFIG):-1;
 else result=platform_write(AGH_CONFIG,data,(size_t)count,0600);
 explicit_bzero(data,AGH_SNAPSHOT_MAX+1);free(data);return result;
}
static int adguard_prepare(const struct json *json,int params,const char *target,const char *transaction) {
 char action[32],body[6500],memory[16],candidate[2048];
 if(strcmp(target,"router")||settings_string(json,params,"action",action,sizeof(action),true)<0)return -1;
 if(!strcmp(action,"lifecycle")){
  const char *const keys[]={"action","enabled","memoryMiB","upstream"};
  bool enabled;unsigned limit;char upstream[254];
  if(json_keys(json,params,keys,4)||settings_boolean(json,params,"enabled",&enabled)||settings_integer(json,params,"memoryMiB",16,128,&limit)||settings_string(json,params,"upstream",upstream,sizeof(upstream),false)<0||(*upstream&&!settings_ipv4(upstream)&&!settings_ipv6(upstream)&&!settings_hostname(upstream)))return -1;
  int config_fd=fixed_open(AGH_CONFIG,O_RDONLY,0);
  bool configured=config_fd>=0;close_fd(&config_fd);
  if(enabled&&!configured&&!*upstream)return -1;
   if(enabled&&!agh_installed())return -1;
  snprintf(memory,sizeof(memory),"%u\n",limit);
  /* Only used for first provisioning. Existing engine settings are retained. */
  snprintf(candidate,sizeof(candidate),"http:\n  address: 127.0.0.1:3001\nusers: []\ndns:\n  bind_hosts:\n    - 127.0.0.1\n  port: 5353\n  upstream_dns:\n    - '%s'\ndhcp:\n  enabled: false\nschema_version: 35\n",upstream);
  if(settings_put(transaction,"agh-enabled",enabled?"1\n":"0\n",2,0600)||settings_put(transaction,"agh-memory",memory,strlen(memory),0600)||settings_put(transaction,"agh-initial",candidate,strlen(candidate),0600))return -1;
 }else{
  const char *const keys[]={"action","body"};struct json parsed;
  const struct agh_endpoint *endpoint=agh_endpoint(action);
  if(!endpoint||!endpoint->post||json_keys(json,params,keys,2)||settings_string(json,params,"body",body,sizeof(body),true)<0||json_parse(&parsed,body,strlen(body)))return -1;
  if(settings_put(transaction,"agh-body",body,strlen(body),0600))return -1;
 }
 return settings_put(transaction,"agh-action",action,strlen(action),0600)||agh_snapshot(transaction)||settings_snapshot_file(transaction,"agh-enabled-old",AGH_ENABLED)||settings_snapshot_file(transaction,"agh-memory-old",AGH_MEMORY);
}
/* s6 "down" precedes finish. Wait for down-and-ready before replacing
 * YAML or mounting another engine. A failed unmount must not stack mounts. */
static int agh_stop(void) {
 const char *const stop[]={"/bin/s6-svc","-d","/run/service/adguard",NULL};
 const char *const wait[]={"/bin/s6-svwait","-D","-t","5000","/run/service/adguard",NULL};
 char output[256];
 return platform_run(stop,NULL,0,output,sizeof(output),1500)<0 ||
        platform_run(wait,NULL,0,output,sizeof(output),5300)<0;
}
static int agh_start(void) {
 const char *const argv[]={"/bin/s6-svc","-u","/run/service/adguard",NULL};
 const char *const dns[]={"/bin/s6-svc","-r","/run/service/dnsmasq",NULL};
 char output[256];
 if(platform_run(argv,NULL,0,output,sizeof(output),1500)<0)return -1;
 char enabled[8],status[SETTINGS_RESULT_MAX];
 if(!mgmt_test && settings_read_file(AGH_ENABLED,enabled,sizeof(enabled))>0 && enabled[0]=='1'){
  uint64_t deadline=boottime_ms()+10000;
  while(agh_http("/status",NULL,status,sizeof(status))<0){
   if(boottime_ms()>=deadline)return -1;
   usleep(100000);
  }
 }
 return platform_run(dns,NULL,0,output,sizeof(output),1500)<0;
}
static int adguard_apply(const char *target,const char *transaction,bool rollback) {
 char action[32],body[6500],response[SETTINGS_RESULT_MAX];
 if(strcmp(target,"router"))return -1;
 char directory_path[768];path_name(directory_path,sizeof(directory_path),"/etc/adguard");
 if(mkdir(directory_path,0700)&&errno!=EEXIST)return -1;
 if(rollback){
  /* Stop in-flight upstream fetches before restoring YAML, otherwise a late
   * request could overwrite the rollback snapshot after an API timeout. */
  if(agh_stop())return -1;
  return agh_restore(transaction)||settings_restore_file(transaction,"agh-enabled-old",AGH_ENABLED)||settings_restore_file(transaction,"agh-memory-old",AGH_MEMORY)||agh_start();
 }
 if(settings_get(transaction,"agh-action",action,sizeof(action))<0)return -1;
 if(!strcmp(action,"lifecycle")){
  int fd=fixed_open(AGH_CONFIG,O_RDONLY,0);bool exists=fd>=0;close_fd(&fd);
  char enabled[8];if(settings_get(transaction,"agh-enabled",enabled,sizeof(enabled))<0)return -1;
  if(agh_stop())return -1;
  if((!exists&&enabled[0]=='1'&&settings_install(transaction,"agh-initial",AGH_CONFIG,0600))||settings_install(transaction,"agh-memory",AGH_MEMORY,0600)||settings_install(transaction,"agh-enabled",AGH_ENABLED,0600))return -1;
  return agh_start();
 }
 const struct agh_endpoint *endpoint=agh_endpoint(action);
 if(!endpoint||!endpoint->post||settings_get(transaction,"agh-body",body,sizeof(body))<0)return -1;
 return agh_http(endpoint->post,body,response,sizeof(response))<0?-1:0;
}
/* Engine fields can contain credentials in URL userinfo, queries or path IDs.
 * Redact upstream/key fields by name and any URL-shaped string recursively. */
static bool agh_sensitive_key(const char *key) {
 return strcasestr(key,"upstream")||strcasestr(key,"password")||
        strcasestr(key,"private")||strcasestr(key,"secret")||
        strcasestr(key,"token")||strcasestr(key,"certificate")||
        !strcmp(key,"url")||!strcmp(key,"file");
}
static int agh_public_json(const struct json *json,int token,struct buffer *out) {
 if(token<0||token>=json->count)return -1;
 const struct json_token *value=&json->t[token];
 if(value->type=='{'||value->type=='['){
  bool object=value->type=='{',comma=false;
  buffer_printf(out,"%c",value->type);
  for(int child=token+1;child<value->next;){
   bool secret=false;
   if(object){
    char key[256];if(json_string(json,child,key,sizeof(key))<0)return -1;
    buffer_string(out,key);buffer_printf(out,":");
    secret=agh_sensitive_key(key);child++;
   }
   if(secret)buffer_printf(out,"null");
   else if(agh_public_json(json,child,out))return -1;
   child=json->t[child].next;
   comma=child<value->next;if(comma)buffer_printf(out,",");
  }
  buffer_printf(out,"%c",object?'}':']');
 }else if(value->type=='s'){
  char text[SETTINGS_RESULT_MAX];
  if(json_string(json,token,text,sizeof(text))<0)return -1;
  buffer_string(out,strstr(text,"://")||strstr(text,":\\/\\/")||strcasestr(text,"token=")?"[redacted]":text);
  explicit_bzero(text,sizeof(text));
 }else buffer_printf(out,"%.*s",value->end-value->start,json->s+value->start);
 return out->failed?-1:0;
}
static int adguard_diagnostic(const char *tool,const char *target,char *out,size_t cap) {
 if(strcmp(tool,"adguard-get"))return -1;
 const struct agh_endpoint *endpoint=agh_endpoint(target);
 if(!endpoint)return -1;
 char raw[SETTINGS_RESULT_MAX];
 int n=agh_http(endpoint->get,NULL,raw,sizeof(raw));
 if(n==-2){
  const char *message="{\"available\":false,\"bounded\":true,\"reason\":\"engine_response_exceeds_8k\",\"hint\":\"Reduce the query scope; configuration is retained without truncation.\"}";
  if(strlen(message)>=cap)return -1;
  strcpy(out,message);return (int)strlen(out);
 }
 if(n<0)return -1;
 struct json json;struct buffer buffer;
 buffer_init(&buffer,out,cap);
 int result=json_parse(&json,raw,(size_t)n)||agh_public_json(&json,0,&buffer)?-1:(int)buffer.used;
 explicit_bzero(raw,sizeof(raw));return result;
}
#endif
