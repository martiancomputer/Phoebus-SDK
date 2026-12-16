/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Reuse the real-command namespace harness, including its service stubs. */
#define main existing_wireguard_regressions
#include "vpn-network.c"
#undef main
int __wrap_tailscale_peerapi_endpoint(int family,char *address,size_t capacity) {
  snprintf(address,capacity,"%s",family==AF_INET?"203.0.113.1":"2001:db8:1::1");return 40123;
}
int main(void) {
  char root[] = "/tmp/subnet-network-XXXXXX";
  assert(mkdtemp(root));
  strcpy(mgmt_prefix, root);
  const char *directories[] = {"/run", RUNTIME, RUNTIME "/mgmtd", "/etc",
      "/etc/router-mgmt", "/proc", "/proc/net", "/proc/sys", "/proc/sys/net",
      "/proc/sys/net/bridge", RUNTIME "/mgmtd/wireless"};
  for (unsigned i=0;i<sizeof(directories)/sizeof(directories[0]);i++)
    directory(directories[i]);
  file("/proc/sys/net/bridge/bridge-nf-call-iptables", "0\n");
  file("/proc/sys/net/bridge/bridge-nf-call-ip6tables", "0\n");
  file(RUNTIME "/mgmtd/wireless/zone-home.json",
       "{\"vlan\":1,\"subnet\":\"198.18.0.0/24\",\"gateway\":\"198.18.0.1\","
       "\"dhcpStart\":\"198.18.0.100\",\"dhcpEnd\":\"198.18.0.150\"}");
  file("/run/wan_iface", "wan-test\n");
  file("/etc/udhcpd.conf", "start 198.18.0.100\nend 198.18.0.150\noption subnet 255.255.255.0\noption router 198.18.0.1\n");
  file("/etc/dnsmasq-policy.conf", "");
  if (getenv("TEST_IPV6_NAT"))
    file("/proc/net/ip6_tables_names", "nat\n");
  file("/etc/router-mgmt/tailscale-prefs.json",getenv("TEST_ADVERTISE_EXIT") ?
       "{\"WantRunning\":true,\"AdvertiseRoutes\":[\"198.18.0.0/24\",\"0.0.0.0/0\",\"::/0\"]}" :
       "{\"WantRunning\":true,\"AdvertiseRoutes\":[\"198.18.0.0/24\"]}");
  if (getenv("TEST_IPSEC"))
    file(RUNTIME "/mgmtd/ipsec.json",
         "{\"enabled\":true,\"inbound\":false,\"responder\":true,\"peer\":\"192.0.2.1\","
         "\"remote\":\"198.18.1.0/24\",\"localId\":\"home.example\",\"remoteId\":\"peer.example\","
         "\"auth\":\"pubkey\",\"password\":\"\"}");
  if (getenv("TEST_RESERVATION")) {
    file(RUNTIME "/mgmtd/policy.json",
         "{\"devices\":[{\"mac\":\"02:00:00:00:00:01\",\"ip\":\"198.18.0.100\","
         "\"zone\":\"home\",\"blocked\":false,\"reserved\":true,\"via\":\"direct\","
         "\"mode\":\"all\",\"failClosed\":false,\"exitNode\":\"\",\"rules\":[]}],\"forwards\":[]}");
    assert(!policy_reconcile());
    return 0;
  }
  file(RUNTIME "/mgmtd/policy.json",
       "{\"devices\":[{\"mac\":\"02:00:00:00:00:01\",\"ip\":\"198.18.0.100\","
       "\"zone\":\"home\",\"blocked\":false,\"reserved\":false,\"via\":\"wg-ui0\","
       "\"mode\":\"all\",\"failClosed\":true,\"exitNode\":\"\",\"rules\":[]}],\"forwards\":[]}");
  assert(!policy_reconcile());
  puts("PASS subnet policy installed with a fail-closed LAN client");
  return 0;
}
