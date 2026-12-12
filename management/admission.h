/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef ACCESS_ADMISSION_H
#define ACCESS_ADMISSION_H
#include <sys/un.h>
#include <arpa/inet.h>
static inline void guard_event(const char *kind, const char *ip) {
  if (mgmt_test) return;
  int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
  if(fd<0)return;
  char text[96];
  struct sockaddr_un addr={.sun_family=AF_UNIX,.sun_path="/run/access-guard/event"};
  int n=snprintf(text,sizeof(text),"%s %s",kind,ip);
  if(n>0 && (size_t)n<sizeof(text))
    (void)sendto(fd,text,n,MSG_DONTWAIT|MSG_NOSIGNAL,(void*)&addr,sizeof(addr));
  close(fd);
}
static inline bool guard_blocked(const char *ip) {
  char path[128],data[40],extra;
  unsigned char bytes[16];
  unsigned long long end;
  if(inet_pton(AF_INET,ip,bytes)!=1 && inet_pton(AF_INET6,ip,bytes)!=1)return false;
  snprintf(path,sizeof(path),"/run/access-guard/blocked/%.45s",ip);
  return read_small(path,data,sizeof(data))>0 && sscanf(data,"%llu %c",&end,&extra)==1 &&
         (!end || boottime_ms()/1000<end);
}
#endif
