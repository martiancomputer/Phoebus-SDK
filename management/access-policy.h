/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "access.h"
#include "network.h"
#include "policy.h"
#include <poll.h>

#define GUARD_POLICY "/etc/phoebus/access-guard.json"
static int guard_call(const char *op,const char *arg,char *out,size_t cap){
  char packet[112];
  struct sockaddr_un a={.sun_family=AF_UNIX,.sun_path="/run/access-guard/control"};
  int n=snprintf(packet,sizeof(packet),"%s %s",op,arg);
  if(n<=0||(size_t)n>=sizeof(packet)||mgmt_test)return -1;
  int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0),ret=-1;
  if(fd<0)return -1;
  struct ucred peer;socklen_t length=sizeof(peer);
  if(!connect(fd,(void*)&a,sizeof(a))&&!getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&length)&&
     length==sizeof(peer)&&!peer.uid&&send(fd,packet,n,MSG_NOSIGNAL)==n){
    struct pollfd p={.fd=fd,.events=POLLIN};
    if(poll(&p,1,600)>0)ret=ipc_recv(fd,out,cap);
  }
  close_fd(&fd);return ret;
}
static int webaccess_read(const char *target,char *out,size_t cap){
  if(strcmp(target,"router"))return -1;
  struct web_policy p=web_policy_read();
  int n=snprintf(out,cap,"{\"minutes\":%u,\"two\":%s,\"tailscale\":%s,\"burst\":%u,\"requests\":%u,\"handshakes\":%u}",p.seconds/60,p.sessions==2?"true":"false",p.tailnet?"true":"false",p.burst,p.requests,p.handshakes);
  return n<0||(size_t)n>=cap?-1:n;
}
static int webaccess_prepare(const struct json *j,int params,const char *target,const char *tx){
  const char *const keys[]={"minutes","two","tailscale","burst","requests","handshakes"};
  unsigned minutes,burst,requests,handshakes;bool two,ts;char data[64];
  if(strcmp(target,"router")||json_keys(j,params,keys,6)||
     settings_integer(j,params,"burst",4,20,&burst)||settings_integer(j,params,"requests",4,20,&requests)||
     settings_integer(j,params,"handshakes",1,3,&handshakes)||
     settings_integer(j,params,"minutes",15,60,&minutes)||(minutes!=15&&minutes!=30&&minutes!=60)||
     settings_boolean(j,params,"two",&two)||settings_boolean(j,params,"tailscale",&ts))return -1;
  int n=snprintf(data,sizeof(data),"%u %u %u %u %u %u\n",minutes*60,two?2:1,ts?1:0,burst,requests,handshakes);
  return settings_snapshot_file(tx,"web-old",WEB_POLICY)||settings_put(tx,"web-new",data,n,0600);
}
static int webaccess_apply(const char *target,const char *tx,bool rollback){
  if(strcmp(target,"router")||(rollback?settings_restore_file(tx,"web-old",WEB_POLICY):
     settings_install(tx,"web-new",WEB_POLICY,0644)))return -1;
  return policy_reconcile();
}
static int guard_read(const char *target,char *out,size_t cap){
  if(strcmp(target,"router"))return -1;
  return read_or(GUARD_POLICY,"{\"Failures\":6,\"Window\":60,\"Duration\":120,\"Flood\":30,\"Escalate\":true,\"Trusted\":\"\"}",out,cap);
}
static int guard_prepare(const struct json *j,int params,const char *target,const char *tx){
  const char *const fields[]={"Failures","Window","Duration","Flood","Escalate","Trusted"};
  unsigned n;bool escalate;char list[401],body[1024],*save;
  if(strcmp(target,"router")||json_keys(j,params,fields,6)||
     settings_integer(j,params,"Failures",2,50,&n)||settings_integer(j,params,"Window",10,3600,&n)||
     settings_integer(j,params,"Duration",10,3600,&n)||settings_integer(j,params,"Flood",10,600,&n)||
     settings_boolean(j,params,"Escalate",&escalate)||settings_string(j,params,"Trusted",list,sizeof(list),false)<0||
     settings_copy_json(j,params,body,sizeof(body))<0)return -1;
  for(char *ip=strtok_r(list," ",&save);ip;ip=strtok_r(NULL," ",&save)){
    char normalized[INET6_ADDRSTRLEN];unsigned char raw[16];int af=strchr(ip,':')?AF_INET6:AF_INET;
    if(inet_pton(af,ip,raw)!=1||!inet_ntop(af,raw,normalized,sizeof(normalized))||strcmp(ip,normalized))return -1;
  }
  return settings_snapshot_file(tx,"guard-old",GUARD_POLICY)||settings_put(tx,"guard-new",body,strlen(body),0600);
}
static int guard_apply(const char *target,const char *tx,bool rollback){
  char reply[128];
  if(strcmp(target,"router")||(rollback?settings_restore_file(tx,"guard-old",GUARD_POLICY):
     settings_install(tx,"guard-new",GUARD_POLICY,0600)))return -1;
  return mgmt_test||guard_call("reload","",reply,sizeof(reply))>0?0:-1;
}
