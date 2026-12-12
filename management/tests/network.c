/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Native fixtures use MGMT_TEST's non-executing command transport. */
#include "../network.c"
#include <assert.h>
#include <ftw.h>
#include <sys/stat.h>
#include <unistd.h>

int policy_reconcile(void) { return 0; }
int policy_ipv6_allowed(void) { return 0; }
bool wifi_busy(void) { return false; }
int tailscale_operation(const char *operation, const struct json *json,
                        int params, char *output, size_t capacity) {
  (void)operation;
  (void)json;
  (void)params;
  (void)output;
  (void)capacity;
  return -1;
}
static void directory(const char *relative) {
  char path[768];
  path_name(path, sizeof(path), relative);
  assert(!mkdir(path, 0700));
}
static void file(const char *path, const char *data) {
  assert(!platform_write(path, data, strlen(data), 0600));
}
static struct json parsed(const char *text) {
  struct json json;
  assert(!json_parse(&json, text, strlen(text)));
  return json;
}
static void validate(void) {
  struct wan_config wan = {0};
  struct json j =
      parsed("{\"wanMode\":\"static\",\"wanVlan\":\"100\",\"wanMtu\":1500,"
             "\"wanAddress\":\"192.0.2.2/24\",\"wanGateway\":\"192.0.2.1\"}");
  assert(!parse_wan(&j, 0, &wan));
  j = parsed("{\"wanMode\":\"dhcp\",\"wanVlan\":\"1;id\",\"wanMtu\":1500}");
  assert(parse_wan(&j, 0, &wan));
  j = parsed("{\"wanMode\":\"dhcp\",\"wanVlan\":\"4095\",\"wanMtu\":1500}");
  assert(parse_wan(&j, 0, &wan));
  j = parsed(
      "{\"wanMode\":\"pppoe\",\"wanMtu\":1500,\"pppoeUsername\":\"sample\"}");
  assert(parse_wan(&j, 0, &wan));
  j = parsed("{\"wanMode\":\"dhcp\",\"wanMtu\":1500,\"command\":\"id\"}");
  assert(parse_wan(&j, 0, &wan));
  struct dns_config dns = {0};
  j = parsed("{\"dns1\":\"192.0.2.53\",\"dns2\":\"2001:db8::53\","
             "\"forceIoTDns\":false,\"forceGuestDns\":true}");
  assert(!parse_dns(&j, 0, &dns));
  j = parsed("{\"dns1\":\"192.0.2.53\",\"dns2\":\"\",\"forceIoTDns\":\"true\","
             "\"forceGuestDns\":false}");
  assert(parse_dns(&j, 0, &dns));
  struct ipv6_config v6 = {0};
  j = parsed("{\"ipv6\":true,\"ipv6Mode\":\"slaac\",\"ra\":true}");
  assert(parse_ipv6(&j, 0, &v6));
  j = parsed("{\"ipv6\":true,\"ipv6Mode\":\"prefix-delegation\",\"ra\":true}");
  assert(!parse_ipv6(&j, 0, &v6));
  j = parsed("{\"ipv6\":true,\"ipv6Mode\":\"pd-only\",\"ra\":true}");
  assert(!parse_ipv6(&j, 0, &v6));
  j = parsed("{\"ipv6\":true,\"ipv6Mode\":\"dhcp6\",\"ra\":true}");
  assert(parse_ipv6(&j, 0, &v6));
  j = parsed("{\"ipv6\":true,\"ipv6Mode\":\"dhcp6\",\"ra\":false}");
  assert(!parse_ipv6(&j, 0, &v6));
  struct routes_config routes = {0};
  j = parsed("{\"rows\":[{\"id\":\"v6\",\"destination\":\"2001:db8:5::/64\","
             "\"gateway\":\"\",\"iface\":\"br-iot\",\"metric\":10}]}");
  assert(!parse_routes(&j, 0, &routes));
  routes.count = 0;
  j = parsed(
      "{\"rows\":[{\"id\":\"r1\",\"destination\":\"198.51.100.0/"
      "24\",\"gateway\":\"192.0.2.1\",\"iface\":\"testwan\",\"metric\":100}]}");
  assert(!parse_routes(&j, 0, &routes));
  j = parsed(
      "{\"rows\":[{\"id\":\"r1\",\"destination\":\"198.51.100.0/"
      "24\",\"gateway\":\"192.0.2.1\",\"iface\":\";id\",\"metric\":100}]}");
  routes.count = 0;
  assert(parse_routes(&j, 0, &routes));
  j = parsed("{\"rows\":[{\"id\":\"r1\",\"destination\":\"198.51.100.0/"
             "24\",\"gateway\":\"2001:db8::1\",\"iface\":\"testwan\","
             "\"metric\":100}]}");
  routes.count = 0;
  assert(parse_routes(&j, 0, &routes));
  struct sqm_config sqm = {0};
  j = parsed("{\"enabled\":true,\"algorithm\":\"cake\",\"interface\":"
             "\"testwan\",\"down\":90,\"up\":95,\"natAware\":true}");
  assert(!parse_sqm(&j, 0, &sqm));
  j = parsed("{\"enabled\":true,\"algorithm\":\"cake\",\"interface\":\"br0\","
             "\"down\":90,\"up\":95,\"natAware\":true}");
  assert(parse_sqm(&j, 0, &sqm));
  assert(!settings_cidr("192.0.2.2/33", AF_INET));
  assert(!settings_cidr("2001:db8::/129", AF_INET6));
}
static void dns_roundtrip(const char *transaction) {
  const char *old = "nameserver 192.0.2.53\n";
  file("/etc/resolv.conf", old);
  struct json j = parsed("{\"dns1\":\"198.51.100.53\",\"dns2\":\"\","
                         "\"forceIoTDns\":false,\"forceGuestDns\":true}");
  /* Upgrading a router with saved upstream and forced DNS settings must
   * not block boot replay when filtering has subsequently been enabled. */
  directory("/etc/adguard");
  file("/etc/adguard/enabled", "1\n");
  assert(dns_prepare(&j, 0, "router", transaction));
  mgmt_boot_restore = true;
  assert(!dns_prepare(&j, 0, "router", transaction));
  assert(!dns_apply("router", transaction, false));
  char marker[8];
  assert(settings_read_file("/etc/adguard/enabled", marker, sizeof(marker)) == 2);
  assert(!strcmp(marker, "1\n"));
  mgmt_boot_restore = false;
  assert(!dns_apply("router", transaction, true));
  file("/etc/adguard/enabled", "0\n");
  assert(!dns_prepare(&j, 0, "router", transaction));
  assert(!dns_apply("router", transaction, false));
  char actual[2048];
  assert(settings_read_file("/etc/resolv.conf", actual, sizeof(actual)) > 0);
  assert(!strcmp(actual, "nameserver 198.51.100.53\n"));
  assert(!dns_apply("router", transaction, true));
  assert(settings_read_file("/etc/resolv.conf", actual, sizeof(actual)) > 0);
  assert(!strcmp(actual, old));
  assert(settings_read_file("/etc/resolv.manual", actual, sizeof(actual)) < 0 &&
         errno == ENOENT);
}
static void wan_roundtrip(const char *transaction) {
  struct json j =
      parsed("{\"wanMode\":\"pppoe\",\"wanVlan\":\"100\",\"wanMtu\":1492,"
             "\"pppoeUsername\":\"sample\",\"pppoePassword\":\"a\\\"b\\\\c\"}");
  assert(!wan_prepare(&j, 0, "router", transaction));
  assert(!wan_apply("router", transaction, false));
  char actual[2048];
  assert(read_wan("router", actual, sizeof(actual)) > 0);
  assert(strstr(actual, "\"pppoePasswordConfigured\":true"));
  assert(!strstr(actual, "_password") && !strstr(actual, "a\\\"b"));
  assert(settings_read_file("/etc/ppp-ui.options", actual, sizeof(actual)) > 0);
  assert(strstr(actual, "password \"a\\\"b\\\\c\""));
  assert(!wan_apply("router", transaction, true));
  assert(!wan_interface(actual) && !strcmp(actual, "testwan"));
  assert(read_wan("router", actual, sizeof(actual)) > 0 &&
         strstr(actual, "\"wanMode\":\"dhcp\""));
}
static void sqm_roundtrip(void) {
  const char *directory_name = RUNTIME "/mgmtd/sqm-test";
  directory(directory_name);
  const char *policy = "{\"enabled\":true,\"algorithm\":\"cake\",\"interface\":\"testwan\",\"down\":80,\"up\":85,\"natAware\":true,\"overhead\":46,\"mpu\":84,\"diffserv\":\"diffserv3\",\"fairness\":\"triple-isolate\"}";
  struct json json = parsed(policy);
  struct sqm_config config = {0};
  assert(!parse_sqm(&json,0,&config));
  assert(config.overhead == 46 && config.mpu == 84 && !strcmp(config.diffserv,"diffserv3"));
  assert(!sqm_prepare(&json,0,"router",directory_name));
  assert(!sqm_apply("router",directory_name,false));
  assert(network_sqm_enabled() == 1);
  assert(settings_offload_current() == 4);
  assert(network_sqm_restore_mode(-2) == 1);
  assert(!settings_offload_restore(1) && settings_offload_current() == 4);
  char output[12288];
  assert(read_sqm("router",output,sizeof(output)) > 0 && !strcmp(output,policy));
  assert(network_sqm_status(output,sizeof(output)) > 0);
  assert(!json_parse(&json,output,strlen(output)));
  assert(strstr(output,"\"bypassPrevented\":true"));
  assert(!sqm_apply("router",directory_name,true));
  assert(network_sqm_enabled() == 0);
  assert(network_sqm_restore_mode(-1) == -1);
  assert(!settings_offload_restore(1));
  /* Replay must retain the saved administrator mode instead of checkpointing
   * temporary boot quiescence as the pre-SQM policy. */
  file(NETWORK_STATE "sqm-offload","2\n");
  mgmt_boot_restore = true;
  directory(RUNTIME "/mgmtd/sqm-boot-test");
  json = parsed(policy);
  assert(!sqm_prepare(&json,0,"router",RUNTIME "/mgmtd/sqm-boot-test"));
  assert(!sqm_apply("router",RUNTIME "/mgmtd/sqm-boot-test",false));
  assert(network_sqm_restore_mode(-1) == 2);
  mgmt_boot_restore = false;
  /* Unknown keys, injected options and unsupported enum values are rejected. */
  const char *invalid[] = {
    "{\"enabled\":true,\"algorithm\":\"cake\",\"interface\":\"testwan\",\"down\":80,\"up\":85,\"natAware\":true,\"diffserv\":\"diffserv4;id\"}",
    "{\"enabled\":true,\"algorithm\":\"cake\",\"interface\":\"testwan\",\"down\":80,\"up\":85,\"natAware\":true,\"overhead\":257}",
    "{\"enabled\":true,\"algorithm\":\"cake\",\"interface\":\"testwan\",\"down\":80,\"up\":85,\"natAware\":true,\"fairness\":\"none\"}",
    "{\"enabled\":true,\"algorithm\":\"cake\",\"interface\":\"testwan\",\"down\":80,\"up\":85,\"natAware\":true,\"unknown\":0}"
  };
  for (unsigned n=0;n<sizeof(invalid)/sizeof(invalid[0]);n++) {
    json=parsed(invalid[n]); assert(parse_sqm(&json,0,&config));
  }
}
static int remove_fixture(const char *path, const struct stat *st, int type,
                          struct FTW *walk) {
  (void)st;
  (void)type;
  (void)walk;
  return remove(path);
}
int main(void) {
  char root[] = "/tmp/management-network.XXXXXX";
  assert(mkdtemp(root));
  assert(strlen(root) < sizeof(mgmt_prefix));
  strcpy(mgmt_prefix, root);
  mgmt_test = true;
  directory("/run");
  directory(RUNTIME);
  directory(RUNTIME "/mgmtd");
  directory(RUNTIME "/mgmtd/settings");
  directory("/etc");
  file("/run/wan_iface", "testwan\n");
  directory("/proc"); directory("/proc/fc"); directory("/proc/fc/ctrl");
  file("/proc/fc/ctrl/hwnat","1: acceleration\n");
  validate();
  dns_roundtrip(RUNTIME "/mgmtd/settings");
  wan_roundtrip(RUNTIME "/mgmtd/settings");
  sqm_roundtrip();
  assert(!nftw(root, remove_fixture, 16, FTW_DEPTH | FTW_PHYS));
  puts("network validation, secret redaction and RAM apply/rollback passed");
  return 0;
}
