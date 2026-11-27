/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Actual kernel routing, WireGuard and netfilter inside a private namespace. */
#include "../common.h"
#include "../platform.h"
#include "../policy.h"
#include "../vpn.h"
#include <assert.h>
#include <errno.h>
#include <linux/capability.h>
#include <net/if.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
int __real_platform_run(const char *const[], const char *, size_t, char *,
                        size_t, unsigned);
static unsigned reconciles, guard_inserts;
static bool fail_wg, fail_preflight, fail_filter;
int __wrap_platform_run(const char *const argv[], const char *input,
                        size_t size, char *out, size_t capacity,
                        unsigned timeout) {
  const char *tool = NULL;
  if (!strcmp(argv[0], "/bin/s6-svc")) {
    out[0] = 0;
    return 0;
  }
  if (!strcmp(argv[0], "/sbin/sysctl")) {
    out[0] = 0;
    return 0;
  }
  if (!strcmp(argv[0], "/usr/sbin/ip-full"))
    tool = getenv("TEST_IP");
  else if (!strcmp(argv[0], "/usr/bin/wg")) {
    if (fail_wg) {
      fail_wg = false;
      out[0] = 0;
      return -1;
    }
    tool = getenv("TEST_WG");
  } else if (!strcmp(argv[0], "/sbin/iptables"))
    tool = getenv("TEST_IPTABLES");
  else if (!strcmp(argv[0], "/sbin/ip6tables"))
    tool = getenv("TEST_IP6TABLES");
  else if (!strcmp(argv[0], "/sbin/iptables-restore"))
    tool = getenv("TEST_RESTORE");
  else if (!strcmp(argv[0], "/sbin/ip6tables-restore"))
    tool = getenv("TEST_RESTORE6");
  if (!tool) {
    fprintf(stderr, "unexpected tool %s\n", argv[0]);
    abort();
  }
  const char *mapped[40];
  unsigned count = 0;
  while (argv[count]) {
    assert(count < 39);
    mapped[count] = argv[count];
    count++;
  }
  mapped[count] = NULL;
  mapped[0] = tool;
  for (unsigned i = 0; i < count; i++) {
    if (!strcmp(argv[i], "--test") && fail_preflight) {
      out[0] = 0;
      return -1;
    }
    if (!strcmp(argv[i], "-I") && i + 3 < count &&
        !strcmp(argv[i + 1], "FORWARD") &&
        !strcmp(argv[count - 1], "UI_MGMT_G"))
      guard_inserts++;
  }
  bool test_only = false;
  for (unsigned i = 0; i < count; i++)
    if (!strcmp(argv[i], "--test"))
      test_only = true;
  if (input && strstr(input, "UI_MGMT_F")) {
    reconciles++;
    if (fail_filter && !test_only) {
      fail_filter = false;
      out[0] = 0;
      return -1;
    }
  }
  int result = __real_platform_run(mapped, input, size, out, capacity, timeout);
  if (result < 0)
    fprintf(stderr, "command failed %s %s\n", argv[0], argv[1] ? argv[1] : "");
  return result;
}
static void directory(const char *name) {
  char path[768];
  path_name(path, sizeof(path), name);
  assert(!mkdir(path, 0700));
}
static void file(const char *name, const char *text) {
  assert(!platform_write(name, text, strlen(text), 0600));
}
static int command(const char *const args[], char *out, size_t capacity) {
  return __wrap_platform_run(args, NULL, 0, out, capacity, 3000);
}
static void firewall(char *out, size_t capacity) {
  const char *const show[] = {"/sbin/iptables", "-S", "FORWARD", NULL};
  assert(command(show, out, capacity) >= 0);
}
static void import_request(const char *config, bool enabled, char *payload,
                           size_t capacity, struct json *json) {
  struct buffer buffer;
  buffer_init(&buffer, payload, capacity);
  buffer_printf(
      &buffer,
      "{\"action\":\"import\",\"name\":\"fixture\",\"enabled\":%s,\"config\":",
      enabled ? "true" : "false");
  buffer_string(&buffer, config);
  buffer_printf(&buffer, "}");
  assert(!buffer.failed && !json_parse(json, payload, strlen(payload)));
}

int main(void) {
  assert(geteuid() == 0);
  char root[] = "/tmp/vpn-network-XXXXXX";
  assert(mkdtemp(root));
  strcpy(mgmt_prefix, root);
  directory("/run");
  directory(RUNTIME);
  directory(RUNTIME "/mgmtd");
  directory("/etc");
  directory("/transaction");
  directory("/proc");
  directory("/proc/sys");
  directory("/proc/sys/net");
  directory("/proc/sys/net/bridge");
  file("/proc/sys/net/bridge/bridge-nf-call-iptables", "0\n");
  file("/proc/sys/net/bridge/bridge-nf-call-ip6tables", "0\n");
  directory(RUNTIME "/mgmtd/wireless");
  file(RUNTIME "/mgmtd/wireless/zone-home.json",
       "{\"vlan\":1,\"subnet\":\"198.18.0.0/"
       "24\",\"gateway\":\"198.18.0.1\",\"dhcpStart\":\"198.18.0.100\","
       "\"dhcpEnd\":\"198.18.0.150\"}");
  file("/run/wan_iface", "wan-test\n");
  file("/etc/udhcpd.conf", "start 198.18.0.100\nend 198.18.0.150\noption "
                           "subnet 255.255.255.0\noption router 198.18.0.1\n");
  file("/etc/dnsmasq-policy.conf", "");
  const char *const setup[][10] = {
      {"/usr/sbin/ip-full", "link", "set", "lo", "up", NULL},
      {"/usr/sbin/ip-full", "link", "add", "br0", "type", "dummy", NULL},
      {"/usr/sbin/ip-full", "link", "add", "wan-test", "type", "dummy", NULL},
      {"/usr/sbin/ip-full", "address", "add", "198.18.0.1/24", "dev", "br0",
       NULL},
      {"/usr/sbin/ip-full", "address", "add", "198.19.0.2/24", "dev",
       "wan-test", NULL},
      {"/usr/sbin/ip-full", "link", "set", "br0", "up", NULL},
      {"/usr/sbin/ip-full", "link", "set", "wan-test", "up", NULL},
      {"/usr/sbin/ip-full", "route", "add", "default", "via", "198.19.0.1",
       "dev", "wan-test", NULL}};
  char output[8192], before[8192];
  for (unsigned i = 0; i < sizeof(setup) / sizeof(setup[0]); i++)
    assert(command(setup[i], output, sizeof(output)) >= 0);
  struct __user_cap_header_struct header = {.version =
                                                _LINUX_CAPABILITY_VERSION_3};
  struct __user_cap_data_struct caps[2] = {{0}, {0}};
  caps[0].effective = caps[0].permitted =
      (1u << CAP_NET_ADMIN) | (1u << CAP_NET_RAW);
  assert(!syscall(SYS_capset, &header, caps));
  assert(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
  firewall(before, sizeof(before));
  fail_preflight = true;
  assert(policy_reconcile() < 0);
  fail_preflight = false;
  assert(guard_inserts == 0);
  firewall(output, sizeof(output));
  assert(!strcmp(before, output));
  assert(!policy_reconcile());
  firewall(output, sizeof(output));
  assert(!strstr(output, "-j UI_MGMT_G"));
  const char *const route[] = {"/usr/sbin/ip-full", "-4", "route", "show",
                               "default",           NULL};
  assert(command(route, before, sizeof(before)) > 0);
  unsigned char key[32];
  char private[45], public[45], config[2048], payload[4096];
  memset(key, 1, sizeof(key));
  EVP_EncodeBlock((unsigned char *)private, key, 32);
  memset(key, 2, sizeof(key));
  EVP_EncodeBlock((unsigned char *)public, key, 32);
  snprintf(config, sizeof(config),
           "[Interface]\nPrivateKey=%s\nAddress=203.0.113.2/"
           "32\nDNS=203.0.113.53\n[Peer]\nPublicKey=%s\nAllowedIPs=0.0.0.0/"
           "0,::/0\nEndpoint=203.0.113.99:51820\n",
           private, public);
  struct json json;
  import_request(config, false, payload, sizeof(payload), &json);
  const struct settings_adapter *adapter = vpn_adapters;
  assert(!adapter->changes_forwarding(&json, 0, "wg-ui0"));
  assert(!adapter->prepare(&json, 0, "wg-ui0", "/transaction"));
  unsigned old = reconciles;
  assert(!adapter->apply("wg-ui0", "/transaction", false));
  assert(reconciles == old);
  assert(!if_nametoindex("wg-ui0"));
  assert(!adapter->apply("wg-ui0", "/transaction", true));
  import_request(config, true, payload, sizeof(payload), &json);
  assert(!adapter->prepare(&json, 0, "wg-ui0", "/transaction"));
  fail_wg = true;
  assert(adapter->apply("wg-ui0", "/transaction", false) < 0);
  assert(!adapter->apply("wg-ui0", "/transaction", true));
  assert(!if_nametoindex("wg-ui0"));
  assert(!adapter->prepare(&json, 0, "wg-ui0", "/transaction"));
  assert(!adapter->apply("wg-ui0", "/transaction", false));
  assert(if_nametoindex("wg-ui0"));
  assert(command(route, output, sizeof(output)) > 0 && !strcmp(before, output));
  firewall(output, sizeof(output));
  assert(!strstr(output, "-j UI_MGMT_G"));
  assert(!adapter->apply("wg-ui0", "/transaction", true));
  assert(!if_nametoindex("wg-ui0"));

  file(RUNTIME "/mgmtd/policy.json",
       "{\"devices\":[{\"mac\":\"02:00:00:00:00:01\",\"ip\":\"198.18.0.100\","
       "\"zone\":\"home\",\"blocked\":false,\"reserved\":false,\"via\":\"wg-"
       "ui0\",\"mode\":\"all\",\"failClosed\":true,\"exitNode\":\"\",\"rules\":"
       "[]}],\"forwards\":[]}");
  assert(!policy_reconcile());
  const char *const local_route[] = {
      "/usr/sbin/ip-full", "-4",   "route",  "get",
      "198.18.0.101",      "mark", "0x7000", NULL};
  assert(command(local_route, output, sizeof(output)) > 0 &&
         strstr(output, "dev br0"));
  assert(!adapter->prepare(&json, 0, "wg-ui0", "/transaction"));
  fail_filter = true;
  assert(adapter->apply("wg-ui0", "/transaction", false) < 0);
  firewall(output, sizeof(output));
  assert(strstr(output, "-j UI_MGMT_G"));
  assert(!adapter->apply("wg-ui0", "/transaction", true));
  firewall(output, sizeof(output));
  assert(!strstr(output, "-j UI_MGMT_G"));
  assert(!if_nametoindex("wg-ui0"));
  assert(command(route, output, sizeof(output)) > 0 && !strcmp(before, output));

  file(RUNTIME "/mgmtd/policy.json",
       "{\"devices\":[{\"mac\":\"02:00:00:00:00:01\",\"ip\":\"198.18.0.100\","
       "\"zone\":\"home\",\"blocked\":false,\"reserved\":false,\"via\":"
       "\"direct\",\"mode\":\"all\",\"failClosed\":false,\"exitNode\":\"\","
       "\"rules\":[]}],\"forwards\":[]}");
  assert(!policy_reconcile());
  const char *const managed[] = {
      "/usr/sbin/ip-full", "-4", "route", "show", "table", "200", NULL};
  assert(command(managed, output, sizeof(output)) > 0 &&
         strstr(output, "via 198.19.0.1"));
  snprintf(
      config, sizeof(config),
      "[Interface]\nPrivateKey=%s\nAddress=::/"
      "0\n[Peer]\nPublicKey=%s\nAllowedIPs=::/0\nEndpoint=203.0.113.99:51820\n",
      private, public);
  import_request(config, true, payload, sizeof(payload), &json);
  assert(adapter->prepare(&json, 0, "wg-ui1", "/transaction") < 0);
  assert(!if_nametoindex("wg-ui1"));
  assert(command(route, output, sizeof(output)) > 0 && !strcmp(before, output));

  /* A more-specific VPN policy route must not capture the local VLAN. */
  const char *const capture_local[] = {
      "/usr/sbin/ip-full", "-4", "route", "add", "198.18.0.101/32",
      "dev", "lo", "table", "200", NULL};
  assert(command(capture_local, output, sizeof(output)) >= 0);
  assert(command(local_route, output, sizeof(output)) > 0 && strstr(output, "dev br0"));
  snprintf(config, sizeof(config),
           "[Interface]\nPrivateKey=%s\nAddress=198.18.0.2/32\n"
           "[Peer]\nPublicKey=%s\nAllowedIPs=0.0.0.0/0\n", private, public);
  import_request(config, true, payload, sizeof(payload), &json);
  assert(!adapter->prepare(&json, 0, "wg-ui1", "/transaction"));
  assert(!adapter->apply("wg-ui1", "/transaction", false));
  assert(if_nametoindex("wg-ui1"));
  assert(!adapter->apply("wg-ui1", "/transaction", true));

  const char *server = "{\"action\":\"configure\",\"enabled\":true,\"port\":"
                       "51820,\"address\":\"203.0.113.1/24\"}";
  assert(!json_parse(&json, server, strlen(server)));
  assert(!adapter->prepare(&json, 0, "server", "/transaction"));
  assert(!adapter->apply("server", "/transaction", false) &&
         if_nametoindex("wg0"));
  assert(!adapter->apply("server", "/transaction", true) &&
         !if_nametoindex("wg0"));
  assert(command(local_route, output, sizeof(output)) > 0 &&
         strstr(output, "dev br0"));
  firewall(output, sizeof(output));
  assert(!strstr(output, "-j UI_MGMT_G"));
  assert(command(route, output, sizeof(output)) > 0 && !strcmp(before, output));
  puts("PASS namespace kernel firewall/routing, inactive import, WireGuard "
       "setconf failure, guarded firewall failure and rollback");
  return 0;
}
