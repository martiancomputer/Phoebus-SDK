/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../platform.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/socket.h>
int tailscale_boot_start(void);
static unsigned policy_calls;
static bool policy_failure, retry_busy, retry_recovery;
int policy_reconcile(void) { policy_calls++; return policy_failure ? -1 : 0; }
bool wifi_busy(void) { return false; }
bool __wrap_settings_busy(void) { return retry_busy; }
bool __wrap_settings_recovery_required(void) { return retry_recovery; }
void tailscale_test_network_event(uint64_t now);
uint64_t tailscale_test_network_tick(uint64_t now);
int main(int argc,char **argv) {
  assert(argc==2&&strlen(argv[1])<sizeof(mgmt_prefix));
  strcpy(mgmt_prefix,argv[1]);
  mgmt_test=true;
  assert(tailscale_boot_start()<0);
  mgmt_boot_restore=true;
  assert(tailscale_boot_start()<0); /* No replay barrier/uplink: never warm. */
  char fixture[768];
  path_name(fixture,sizeof(fixture),RUNTIME);assert(!mkdir(fixture,0700));
  path_name(fixture,sizeof(fixture),RUNTIME "/mgmtd");assert(!mkdir(fixture,0700));
  assert(!platform_write(RUNTIME "/boot-replay","",0,0600));
  assert(!platform_write(RUNTIME "/mgmtd/uplink-restored","1",1,0600));
  assert(tailscale_boot_start()<0); /* IPv4 forwarding still enabled. */
  assert(!platform_write("/proc/sys/net/ipv4/ip_forward","0\n",2,0600));
  assert(!tailscale_boot_start() && mgmt_boot_restore);
  assert(!platform_write("/proc/sys/net/ipv6/conf/all/forwarding","1\n",2,0600));
  assert(tailscale_boot_start()<0);
  assert(!platform_write("/proc/sys/net/ipv6/conf/all/forwarding","0\n",2,0600));
  assert(!platform_write("/proc/sys/net/ipv4/ip_forward","1\n",2,0600));
  mgmt_boot_restore=false;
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
  const char *params="{\"enabled\":true,\"advertiseHome\":false,\"advertiseExit\":false,"
      "\"acceptRoutes\":false,\"exitNode\":\"\",\"allowLanAccess\":false,\"shieldsUp\":false}";
  assert(!json_parse(&json,params,strlen(params)));
  assert(!adapter->prepare(&json,0,"router","/transaction"));
  assert(!adapter->apply("router","/transaction",false));
  assert(adapter->read("router",output,sizeof(output))>0);
  assert(strstr(output,"\"shieldsUp\":false") && strstr(output,"\"advertiseExit\":false"));
  assert(!adapter->apply("router","/transaction",true));
  params="{\"enabled\":true,\"advertiseHome\":true,\"advertiseExit\":false,"
      "\"acceptRoutes\":false,\"exitNode\":\"\",\"allowLanAccess\":false,\"shieldsUp\":true}";
  assert(!json_parse(&json,params,strlen(params)));
  assert(!adapter->prepare(&json,0,"router","/transaction"));
  assert(!adapter->apply("router","/transaction",false));
  assert(adapter->read("router",output,sizeof(output))>0 && strstr(output,"\"shieldsUp\":true"));
  assert(!adapter->apply("router","/transaction",true));
  params="{\"enabled\":true,\"advertiseHome\":true,\"acceptRoutes\":true,"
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
  /* Replay done while WAN is offline; only event-triggered finite retries run. */
  assert(!platform_write("/peerapi-mode", "offline", 7, 0600));
  unsigned before = policy_calls;
  tailscale_test_network_event(1000);
  assert(tailscale_test_network_tick(1000)==3000); /* boot marker not present */
  assert(policy_calls==before);
  assert(!platform_write(RUNTIME "/config-restored", "", 0, 0600));
  assert(tailscale_test_network_tick(3000)==5000); /* null PeerAPI needs no policy mutation */
  assert(policy_calls==before);
  assert(!platform_write("/peerapi-mode", "online", 6, 0600));
  retry_busy=true;
  assert(tailscale_test_network_tick(5000)==7000 && policy_calls==before);
  retry_busy=false; retry_recovery=true;
  assert(tailscale_test_network_tick(7000)==9000 && policy_calls==before);
  retry_recovery=false; policy_failure=true;
  assert(tailscale_test_network_tick(9000)==11000 && policy_calls==before+1);
  policy_failure=false;
  assert(tailscale_test_network_tick(11000)==UINT64_MAX && policy_calls==before+2);
  tailscale_test_network_event(12000);
  assert(tailscale_test_network_tick(12000)==UINT64_MAX && policy_calls==before+2); /* unchanged tuple */
  assert(!platform_write("/peerapi-mode", "changed", 7, 0600));
  tailscale_test_network_event(13000);
  assert(tailscale_test_network_tick(13000)==UINT64_MAX && policy_calls==before+3);
  assert(!platform_write("/peerapi-mode", "malformed", 9, 0600));
  tailscale_test_network_event(14000);
  assert(tailscale_test_network_tick(14000)==16000 && policy_calls==before+3);
  /* Repeated events coalesce, cannot extend the window indefinitely. */
  tailscale_test_network_event(43000);
  assert(tailscale_test_network_tick(44000)==UINT64_MAX && policy_calls==before+3);
  assert(!platform_write("/peerapi-mode", "offline", 7, 0600));
  tailscale_test_network_event(50000);
  assert(tailscale_test_network_tick(50000)==52000 && policy_calls==before+4); /* revoke stale listener */
  for (uint64_t now=52000; now<80000; now+=2000)
    (void)tailscale_test_network_tick(now);
  assert(tailscale_test_network_tick(80000)==UINT64_MAX);
  assert(policy_calls==before+4);
  /* The boot-ready inotify event can arm a fresh window after an early one expired. */
  assert(!platform_write("/peerapi-mode", "online", 6, 0600));
  tailscale_test_network_event(90000);
  assert(tailscale_test_network_tick(90000)==UINT64_MAX && policy_calls==before+5);
  puts("Tailscale LocalAPI, redaction and bounded event-driven PeerAPI recovery passed");
}
