/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MGMT_IPSEC_CONFIG_H
#define MGMT_IPSEC_CONFIG_H
#include "settings.h"
#include "wireless.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define IKE_STATE RUNTIME "/mgmtd/ipsec.json"
#define IKE_RUN "/run/ipsec"
#define IKE_CONF IKE_RUN "/conf"
#define IKE_CERTS "/etc/phoebus/ipsec"
struct ike_profile {
  bool enabled, responder, inbound;
  char peer[16], remote[20], local_id[128], remote_id[128], auth[8], secret[129];
};

static inline int ike_parse(const struct json *j, int at, struct ike_profile *p) {
  const char *const fields[] = {"enabled","responder","inbound","peer","remote",
                                "localId","remoteId","auth","password"};
#define READ_IKE(field,key) settings_string(j,at,key,p->field,sizeof(p->field),false) < 0
  if (json_keys(j,at,fields,9) || settings_boolean(j,at,"enabled",&p->enabled) ||
      settings_boolean(j,at,"responder",&p->responder) ||
      settings_boolean(j,at,"inbound",&p->inbound) ||
      READ_IKE(peer,"peer") || READ_IKE(remote,"remote") ||
      READ_IKE(local_id,"localId") || READ_IKE(remote_id,"remoteId") ||
      READ_IKE(auth,"auth") || READ_IKE(secret,"password")) return -1;
#undef READ_IKE
  if (!p->enabled) return 0;
  struct in_addr host, net;
  if (!settings_hostname(p->local_id) || !settings_hostname(p->remote_id) ||
      !strcasecmp(p->local_id,p->remote_id) ||
      (strcmp(p->auth,"psk") && strcmp(p->auth,"pubkey")) ||
      inet_pton(AF_INET,p->peer,&host)!=1 || !settings_cidr(p->remote,AF_INET))
    return -1;
  char address[20];
  strcpy(address,p->remote);
  char *slash=strchr(address,'/');
  if (!slash) return -1;
  *slash++=0;
  unsigned bits = (unsigned)strtoul(slash,NULL,10);
  if (bits<8 || bits>32 || *slash=='0' || inet_pton(AF_INET,address,&net)!=1) return -1;
  uint32_t base=ntohl(net.s_addr), peer=ntohl(host.s_addr), mask=UINT32_MAX<<(32-bits);
  if ((base & mask)!=base || (peer & mask)==base || !(peer>>24) || !(base>>24) ||
      (peer>>24)==127 || (base>>24)==127 || (peer>>24)>=224 || (base>>24)>=224)
    return -1;
  return 0;
}
static inline int ike_load(struct ike_profile *p) {
  char text[2048];
  int n=settings_read_file(IKE_STATE,text,sizeof(text));
  if (n<0) return errno==ENOENT?0:-1;
  struct json j;
  int rc=json_parse(&j,text,n) || ike_parse(&j,0,p);
  explicit_bzero(text,sizeof(text));
  return rc?-1:0;
}
#endif
