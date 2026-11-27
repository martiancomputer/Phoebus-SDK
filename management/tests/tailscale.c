/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../platform.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/socket.h>
int policy_reconcile(void) { return 0; }
int main(int argc,char **argv) {
  assert(argc==2&&strlen(argv[1])<sizeof(mgmt_prefix));
  strcpy(mgmt_prefix,argv[1]);
  mgmt_test=true;
  struct json json;
  assert(!json_parse(&json,"{}",2));
  char output[8192];
  assert(tailscale_operation("tailscale.status",&json,0,output,sizeof(output))>0);
  assert(strstr(output,"test-peer")&&!strstr(output,"PRIVATE_CANARY"));
  char peer_address[64];
  assert(tailscale_peerapi_endpoint(AF_INET,peer_address,sizeof(peer_address))==40123);
  assert(!strcmp(peer_address,"192.0.2.1"));
  assert(tailscale_peerapi_endpoint(AF_INET6,peer_address,sizeof(peer_address))==40124);
  assert(!strcmp(peer_address,"2001:db8::1"));
  const struct settings_adapter *adapter=tailscale_adapters;
  assert(adapter->read("router",output,sizeof(output))>0);
  assert(strstr(output,"\"exitNode\":\"192.0.2.8\""));
  assert(tailscale_exit_matches("192.0.2.8"));
  assert(!tailscale_exit_matches("192.0.2.99"));
  char transaction[768];path_name(transaction,sizeof(transaction),"/transaction");
  assert(!mkdir(transaction,0700));
  const char *params="{\"enabled\":true,\"advertiseHome\":true,\"acceptRoutes\":true,"
      "\"exitNode\":\"192.0.2.8\",\"allowLanAccess\":true}";
  assert(!json_parse(&json,params,strlen(params)));
  assert(!adapter->prepare(&json,0,"router","/transaction"));
  assert(settings_get("/transaction","tailscale-previous",output,sizeof(output))>0);
  assert(strstr(output,"\"ExitNodeID\":\"n-fixture-exit\""));
  assert(!adapter->apply("router","/transaction",false));
  assert(read_small("/proc/sys/net/ipv6/conf/all/forwarding",output,sizeof(output))>0&&output[0]=='1');
  assert(tailscale_exit_matches("192.0.2.8"));
  assert(!adapter->apply("router","/transaction",true));
  assert(read_small("/proc/sys/net/ipv6/conf/all/forwarding",output,sizeof(output))>0&&output[0]=='0');
  assert(tailscale_exit_matches("192.0.2.8"));
  params="{\"enabled\":true,\"advertiseHome\":false,\"advertiseExit\":true,"
      "\"acceptRoutes\":true,\"exitNode\":\"192.0.2.8\",\"allowLanAccess\":true}";
  assert(!json_parse(&json,params,strlen(params)));
  assert(!adapter->prepare(&json,0,"router","/transaction"));
  assert(!adapter->apply("router","/transaction",false));
  assert(read_small("/proc/sys/net/ipv6/conf/all/forwarding",output,sizeof(output))>0&&output[0]=='1');
  assert(tailscale_advertises_exit()==1);
  assert(tailscale_home_route(output,sizeof(output))==0);
  assert(adapter->read("router",output,sizeof(output))>0);
  assert(strstr(output,"\"advertiseExit\":true")&&strstr(output,"\"advertiseHome\":false"));
  assert(!adapter->apply("router","/transaction",true));
  assert(read_small("/proc/sys/net/ipv6/conf/all/forwarding",output,sizeof(output))>0&&output[0]=='0');
  assert(tailscale_advertises_exit()==0);
  assert(tailscale_home_route(output,sizeof(output))>0);
  assert(!json_parse(&json,"{}",2));
  assert(tailscale_operation("tailscale.login",&json,0,output,sizeof(output))>0);
  for(unsigned i=0;i<5;i++) {platform_tick();usleep(270000);}
  assert(tailscale_operation("tailscale.status",&json,0,output,sizeof(output))>0);
  assert(strstr(output,"https://login.tailscale.com/a/test-authorization"));
  assert(strstr(output,"\"online\":true")&&strstr(output,"\"exit\":true"));
  assert(!strstr(output,"PRIVATE_CANARY"));
  assert(tailscale_operation("tailscale.logout",&json,0,output,sizeof(output))>0);
  puts("Tailscale bounded LocalAPI, registration, peer projection and secret redaction passed");
}
