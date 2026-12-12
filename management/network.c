/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "network.h"
#include "platform.h"
#include "policy.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define NETWORK_STATE RUNTIME "/mgmtd/network-"
#define IP "/usr/sbin/ip-full"
#define TC "/sbin/tc"
#define ROUTE_MAX 24

struct wan_config {
  char mode[8], vlan[8], address[32], gateway[INET_ADDRSTRLEN];
  char username[129], password[129];
  unsigned mtu;
};
struct dns_config {
  char first[INET6_ADDRSTRLEN], second[INET6_ADDRSTRLEN];
  bool iot, guest;
};
struct ipv6_config {
  bool enabled, ra;
  char mode[24], address[64], gateway[INET6_ADDRSTRLEN];
};
struct route_config {
  char id[33], destination[64], gateway[INET6_ADDRSTRLEN], interface[IFNAMSIZ];
  unsigned metric;
};
struct routes_config {
  unsigned count;
  struct route_config rows[ROUTE_MAX];
};
struct sqm_config {
  bool enabled, nat;
  unsigned down, up, overhead, mpu;
  char diffserv[16], fairness[16];
  char interface[IFNAMSIZ];
};

static int execute(const char *const argv[]) {
  char output[2048];
  return platform_run(argv, NULL, 0, output, sizeof(output), 2500) < 0 ? -1 : 0;
}
static bool interface_name(const char *name) {
  if (!*name || strlen(name) >= IFNAMSIZ || name[0] == '-')
    return false;
  for (const unsigned char *p = (const unsigned char *)name; *p; p++)
    if (!isalnum(*p) && *p != '-' && *p != '_' && *p != '.')
      return false;
  return true;
}
static int wan_interface(char output[IFNAMSIZ]) {
  if (read_small("/run/wan_iface", output, IFNAMSIZ) < 1)
    return -1;
  output[strcspn(output, "\r\n")] = 0;
  return interface_name(output) && strcmp(output, "br0") &&
                 strcmp(output, "lo") && strncmp(output, "wlan", 4)
             ? 0
             : -1;
}
static int service(const char *name, bool start) {
  return platform_service(name, start);
}
static int state_read(const char *name, char *output, size_t capacity) {
  char path[128];
  snprintf(path, sizeof(path), NETWORK_STATE "%s.json", name);
  return settings_read_file(path, output, capacity);
}
static int state_prepare(const char *name, const char *directory,
                         const char *candidate, size_t length) {
  char path[128];
  snprintf(path, sizeof(path), NETWORK_STATE "%s.json", name);
  return settings_snapshot_file(directory, "network-old-state", path) ||
                 settings_put(directory, "network-new-state", candidate, length,
                              0600)
             ? -1
             : 0;
}
static int state_apply(const char *name, const char *directory, bool rollback) {
  char path[128];
  snprintf(path, sizeof(path), NETWORK_STATE "%s.json", name);
  return rollback
             ? settings_restore_file(directory, "network-old-state", path)
             : settings_install(directory, "network-new-state", path, 0600);
}
static bool router_target(const char *target) {
  return !strcmp(target, "router");
}

static int allowed_keys(const struct json *json, int object,
                        const char *const *keys, size_t count) {
  if (object < 0 || json->t[object].type != '{' || count > 32)
    return -1;
  uint32_t seen = 0;
  for (int token = object + 1; token < json->t[object].next;) {
    char key[48];
    if (json_string(json, token, key, sizeof(key)) < 0)
      return -1;
    size_t i;
    for (i = 0; i < count; i++)
      if (!strcmp(key, keys[i]))
        break;
    if (i == count || (seen & (1u << i)))
      return -1;
    seen |= 1u << i;
    token = json->t[json->t[token].next].next;
  }
  return 0;
}
static int read_wan(const char *target, char *output, size_t capacity) {
  if (!router_target(target))
    return -1;
  char state[2048];
  if (state_read("wan", state, sizeof(state)) < 0) {
    if (errno != ENOENT)
      return -1;
    return snprintf(output, capacity,
                    "{\"wanMode\":\"dhcp\",\"wanVlan\":\"\",\"wanMtu\":1500,"
                    "\"wanAddress\":\"\",\"wanGateway\":\"\",\"pppoeUsername\":"
                    "\"\",\"pppoePasswordConfigured\":false}");
  }
  struct json json;
  struct wan_config config = {0};
  bool configured = false;
  if (json_parse(&json, state, strlen(state)) ||
      settings_string(&json, 0, "wanMode", config.mode, sizeof(config.mode),
                      true) < 0 ||
      settings_string(&json, 0, "wanVlan", config.vlan, sizeof(config.vlan),
                      false) < 0 ||
      settings_string(&json, 0, "wanAddress", config.address,
                      sizeof(config.address), false) < 0 ||
      settings_string(&json, 0, "wanGateway", config.gateway,
                      sizeof(config.gateway), false) < 0 ||
      settings_string(&json, 0, "pppoeUsername", config.username,
                      sizeof(config.username), false) < 0 ||
      settings_boolean(&json, 0, "pppoePasswordConfigured", &configured) ||
      settings_integer(&json, 0, "wanMtu", 576, 9000, &config.mtu))
    return -1;
  struct buffer b;
  buffer_init(&b, output, capacity);
  buffer_printf(&b, "{\"wanMode\":");
  buffer_string(&b, config.mode);
  buffer_printf(&b, ",\"wanVlan\":");
  buffer_string(&b, config.vlan);
  buffer_printf(&b, ",\"wanMtu\":%u,\"wanAddress\":", config.mtu);
  buffer_string(&b, config.address);
  buffer_printf(&b, ",\"wanGateway\":");
  buffer_string(&b, config.gateway);
  buffer_printf(&b, ",\"pppoeUsername\":");
  buffer_string(&b, config.username);
  buffer_printf(&b, ",\"pppoePasswordConfigured\":%s}",
                configured ? "true" : "false");
  explicit_bzero(state, sizeof(state));
  return b.failed ? -1 : (int)b.used;
}
static int parse_wan(const struct json *json, int object,
                     struct wan_config *config) {
  const char *const keys[] = {"wanMode",      "wanVlan",    "wanMtu",
                              "wanAddress",   "wanGateway", "pppoeUsername",
                              "pppoePassword"};
  const char *const modes[] = {"dhcp", "static", "pppoe"};
  if (allowed_keys(json, object, keys, 7) ||
      settings_string(json, object, "wanMode", config->mode,
                      sizeof(config->mode), true) < 0 ||
      !settings_enum(config->mode, modes, 3) ||
      settings_string(json, object, "wanVlan", config->vlan,
                      sizeof(config->vlan), false) < 0 ||
      settings_integer(json, object, "wanMtu", 576, 9000, &config->mtu) ||
      settings_string(json, object, "wanAddress", config->address,
                      sizeof(config->address), false) < 0 ||
      settings_string(json, object, "wanGateway", config->gateway,
                      sizeof(config->gateway), false) < 0 ||
      settings_string(json, object, "pppoeUsername", config->username,
                      sizeof(config->username), false) < 0 ||
      settings_string(json, object, "pppoePassword", config->password,
                      sizeof(config->password), false) < 0)
    return -1;
  if (*config->vlan) {
    for (const char *p = config->vlan; *p; p++)
      if (!isdigit((unsigned char)*p))
        return -1;
    unsigned vlan = (unsigned)strtoul(config->vlan, NULL, 10);
    if (!vlan || vlan > 4094)
      return -1;
  }
  if (!strcmp(config->mode, "static") &&
      (!settings_cidr(config->address, AF_INET) ||
       !settings_ipv4(config->gateway)))
    return -1;
  if (strcmp(config->mode, "static") && (*config->address || *config->gateway))
    return -1;
  if (!strcmp(config->mode, "pppoe") &&
      (!*config->username || config->mtu > 1492))
    return -1;
  return 0;
}
static void ppp_quote(struct buffer *b, const char *value) {
  buffer_printf(b, "\"");
  for (const char *p = value; *p; p++) {
    if (*p == '\\' || *p == '"')
      buffer_printf(b, "\\");
    buffer_printf(b, "%c", *p);
  }
  buffer_printf(b, "\"");
}
static int current_ipv4(const char *interface, char *output, size_t capacity) {
  output[0] = 0;
  if (mgmt_test)
    return 0;
  struct ifaddrs *addresses = NULL;
  if (getifaddrs(&addresses))
    return -1;
  int result = 0;
  for (struct ifaddrs *a = addresses; a; a = a->ifa_next) {
    if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET || !a->ifa_netmask ||
        strcmp(a->ifa_name, interface))
      continue;
    char address[INET_ADDRSTRLEN];
    struct sockaddr_in *value = (struct sockaddr_in *)a->ifa_addr;
    struct sockaddr_in *mask = (struct sockaddr_in *)a->ifa_netmask;
    if (!inet_ntop(AF_INET, &value->sin_addr, address, sizeof(address))) {
      result = -1;
      break;
    }
    unsigned bits = (unsigned)__builtin_popcount(ntohl(mask->sin_addr.s_addr));
    int count = snprintf(output, capacity, "%s/%u", address, bits);
    result = count < 0 || (size_t)count >= capacity ? -1 : 0;
    break;
  }
  freeifaddrs(addresses);
  return result;
}
static int current_gateway(const char *interface,
                           char output[INET_ADDRSTRLEN]) {
  char routes[8192];
  output[0] = 0;
  int count = read_small("/proc/net/route", routes, sizeof(routes));
  if (count < 0)
    return mgmt_test ? 0 : -1;
  const char *line = strchr(routes, '\n');
  while (line && *++line) {
    char device[IFNAMSIZ];
    unsigned long destination, gateway;
    unsigned flags;
    if (sscanf(line, "%15s %lx %lx %x", device, &destination, &gateway,
               &flags) == 4 &&
        !strcmp(device, interface) && destination == 0 && (flags & 3u) == 3u) {
      struct in_addr address = {.s_addr = (in_addr_t)gateway};
      return inet_ntop(AF_INET, &address, output, INET_ADDRSTRLEN) ? 0 : -1;
    }
    line = strchr(line, '\n');
  }
  return 0;
}
static int wan_prepare(const struct json *json, int params, const char *target,
                       const char *directory) {
  struct wan_config config = {0};
  char old_interface[IFNAMSIZ], base[IFNAMSIZ], device[IFNAMSIZ], old_vlan[8],
      address[32], gateway[INET_ADDRSTRLEN], options[1024], state[2048];
  if (!router_target(target) || parse_wan(json, params, &config) ||
      wan_interface(old_interface))
    return -1;
  int count = settings_read_file(NETWORK_STATE "wan-base", base, sizeof(base));
  if (count < 0) {
    if (errno != ENOENT || !strcmp(old_interface, "ppp0"))
      return -1;
    strcpy(base, old_interface);
    if (platform_write(NETWORK_STATE "wan-base", base, strlen(base), 0600))
      return -1;
  }
  if (!interface_name(base))
    return -1;
  count = *config.vlan ? snprintf(device, sizeof(device), "wan-ui")
                       : snprintf(device, sizeof(device), "%s", base);
  char old_public[2048];
  struct json old_json;
  if (read_wan("router", old_public, sizeof(old_public)) < 0 ||
      json_parse(&old_json, old_public, strlen(old_public)) ||
      settings_string(&old_json, 0, "wanVlan", old_vlan, sizeof(old_vlan),
                      false) < 0)
    return -1;
  if (!mgmt_test && if_nametoindex("wan-ui") && !*old_vlan)
    return -1;
  const char *new_active = !strcmp(config.mode, "pppoe") ? "ppp0" : device;
  if (strcmp(old_interface, new_active) || strcmp(old_vlan, config.vlan)) {
    const char *components[] = {"ipv6", "sqm"};
    for (unsigned i = 0; i < 2; i++) {
      char other[1024];
      struct json other_json;
      bool enabled;
      if (state_read(components[i], other, sizeof(other)) < 0) {
        if (errno == ENOENT)
          continue;
        return -1;
      }
      if (json_parse(&other_json, other, strlen(other)) ||
          settings_boolean(&other_json, 0, i ? "enabled" : "ipv6", &enabled) ||
          enabled)
        return -1;
    }
  }
  if (count < 0 || (size_t)count >= sizeof(device) ||
      (current_ipv4(old_interface, address, sizeof(address)) ||
       current_gateway(old_interface, gateway)))
    return -1;
  if (!strcmp(config.mode, "pppoe") && !*config.password) {
    char previous[1024];
    if (settings_read_file("/etc/ppp-ui.options", previous, sizeof(previous)) <
        0)
      return -1;
    /* Reuse a secret only from the existing private pppd options file. */
    struct wan_config old = {0};
    char old_state[2048];
    struct json stored;
    if (state_read("wan", old_state, sizeof(old_state)) < 0 ||
        json_parse(&stored, old_state, strlen(old_state)) ||
        settings_string(&stored, 0, "_password", old.password,
                        sizeof(old.password), true) < 0)
      return -1;
    strcpy(config.password, old.password);
    explicit_bzero(&old, sizeof(old));
    explicit_bzero(old_state, sizeof(old_state));
    explicit_bzero(previous, sizeof(previous));
  }
  struct buffer b;
  buffer_init(&b, options, sizeof(options));
  buffer_printf(&b,
                "plugin "
                "/usr/lib/pppd/"
                "pppoe.so\nnic-%"
                "s\nnodetach\nnoauth\nnoipdefault\ndefaultroute\nreplacedefault"
                "route\nusepeerdns\nunit 0\nmtu %u\nmru %u\nuser ",
                device, config.mtu, config.mtu);
  ppp_quote(&b, config.username);
  buffer_printf(&b, "\npassword ");
  ppp_quote(&b, config.password);
  buffer_printf(&b, "\n");
  if (b.failed ||
      settings_put(directory, "network-new-ppp", options, b.used, 0600))
    return -1;
  buffer_init(&b, state, sizeof(state));
  buffer_printf(&b, "{\"wanMode\":");
  buffer_string(&b, config.mode);
  buffer_printf(&b, ",\"wanVlan\":");
  buffer_string(&b, config.vlan);
  buffer_printf(&b, ",\"wanMtu\":%u,\"wanAddress\":", config.mtu);
  buffer_string(&b, config.address);
  buffer_printf(&b, ",\"wanGateway\":");
  buffer_string(&b, config.gateway);
  buffer_printf(&b, ",\"pppoeUsername\":");
  buffer_string(&b, config.username);
  buffer_printf(&b, ",\"pppoePasswordConfigured\":%s,\"_password\":",
                *config.password ? "true" : "false");
  buffer_string(&b, config.password);
  buffer_printf(&b, "}");
  int result = b.failed || state_prepare("wan", directory, state, b.used) ||
               settings_snapshot_file(directory, "network-old-ppp",
                                      "/etc/ppp-ui.options") ||
               settings_snapshot_file(directory, "network-old-waniface",
                                      "/run/wan_iface") ||
               settings_put(directory, "network-old-address", address,
                            strlen(address), 0600) ||
               settings_put(directory, "network-old-gateway", gateway,
                            strlen(gateway), 0600) ||
               settings_put(directory, "network-old-interface", old_interface,
                            strlen(old_interface), 0600) ||
               settings_put(directory, "network-new-device", device,
                            strlen(device), 0600) ||
               settings_put(directory, "network-old-vlan", old_vlan,
                            strlen(old_vlan), 0600) ||
               settings_put(directory, "network-new-vlan", config.vlan,
                            strlen(config.vlan), 0600);
  explicit_bzero(&config, sizeof(config));
  explicit_bzero(state, sizeof(state));
  explicit_bzero(options, sizeof(options));
  return result ? -1 : 0;
}
static int link_up(const char *interface, unsigned mtu) {
  char number[16];
  snprintf(number, sizeof(number), "%u", mtu);
  const char *const argv[] = {IP,    "link", "set", "dev", interface,
                              "mtu", number, "up",  NULL};
  return execute(argv);
}
static int ipv4_install(const char *interface, const char *address,
                        const char *gateway) {
  const char *const flush[] = {IP,    "-4",      "address", "flush",
                               "dev", interface, NULL};
  if (execute(flush))
    return -1;
  if (*address) {
    const char *const add[] = {IP,      "-4",  "address", "add",
                               address, "dev", interface, NULL};
    if (execute(add))
      return -1;
  }
  if (*gateway) {
    const char *const route[] = {IP,    "-4",    "route", "replace", "default",
                                 "via", gateway, "dev",   interface, NULL};
    if (execute(route))
      return -1;
  }
  return 0;
}
static int wan_apply(const char *target, const char *directory, bool rollback) {
  (void)target;
  char previous[IFNAMSIZ], active[IFNAMSIZ], device[IFNAMSIZ], base[IFNAMSIZ];
  char state[2048], old_vlan[8], new_vlan[8];
  if (settings_get(directory, "network-old-interface", previous,
                   sizeof(previous)) < 0 ||
      settings_read_file(NETWORK_STATE "wan-base", base, sizeof(base)) < 0 ||
      settings_get(directory, "network-old-vlan", old_vlan, sizeof(old_vlan)) <
          0 ||
      settings_get(directory, "network-new-vlan", new_vlan, sizeof(new_vlan)) <
          0 ||
      wan_interface(active) || service("wan", false) ||
      service("ppp-wan", false))
    return -1;
  if (strcmp(active, "ppp0") && (mgmt_test || if_nametoindex(active)) &&
      ipv4_install(active, "", ""))
    return -1;
  if (state_apply("wan", directory, rollback))
    return -1;
  if (rollback) {
    if (settings_restore_file(directory, "network-old-ppp",
                              "/etc/ppp-ui.options"))
      return -1;
  } else if (settings_install(directory, "network-new-ppp",
                              "/etc/ppp-ui.options", 0600))
    return -1;
  struct wan_config config = {.mtu = 1500};
  if (state_read("wan", state, sizeof(state)) < 0) {
    if (errno != ENOENT)
      return -1;
    strcpy(config.mode, "dhcp");
  } else {
    struct json json;
    if (json_parse(&json, state, strlen(state)) ||
        settings_string(&json, 0, "wanMode", config.mode, sizeof(config.mode),
                        true) < 0 ||
        settings_string(&json, 0, "wanVlan", config.vlan, sizeof(config.vlan),
                        false) < 0 ||
        settings_string(&json, 0, "wanAddress", config.address,
                        sizeof(config.address), false) < 0 ||
        settings_string(&json, 0, "wanGateway", config.gateway,
                        sizeof(config.gateway), false) < 0 ||
        settings_integer(&json, 0, "wanMtu", 576, 9000, &config.mtu))
      return -1;
  }
  bool rebuild = strcmp(old_vlan, new_vlan) != 0;
  bool present = !mgmt_test && if_nametoindex("wan-ui");
  if (rebuild && present) {
    const char *const remove[] = {IP, "link", "delete", "dev", "wan-ui", NULL};
    if (execute(remove))
      return -1;
    present = false;
  }
  strcpy(device, *config.vlan ? "wan-ui" : base);
  if (*config.vlan && !present) {
    const char *const create[] = {IP,     "link", "add",       "link",
                                  base,   "name", "wan-ui",    "type",
                                  "vlan", "id",   config.vlan, NULL};
    if (execute(create))
      return -1;
  }
  if (link_up(device, config.mtu))
    return -1;
  const char *logical = !strcmp(config.mode, "pppoe") ? "ppp0" : device;
  if (platform_write("/run/wan_iface", logical, strlen(logical), 0644) ||
      policy_reconcile())
    return -1;
  if (!strcmp(config.mode, "static")) {
    if (ipv4_install(device, config.address, config.gateway))
      return -1;
  } else {
    if (rollback && strcmp(previous, "ppp0")) {
      char address[32], gateway[INET_ADDRSTRLEN];
      if (settings_get(directory, "network-old-address", address,
                       sizeof(address)) < 0 ||
          settings_get(directory, "network-old-gateway", gateway,
                       sizeof(gateway)) < 0 ||
          ipv4_install(device, address, gateway))
        return -1;
    }
    if (service(!strcmp(config.mode, "pppoe") ? "ppp-wan" : "wan", true))
      return -1;
  }
  explicit_bzero(state, sizeof(state));
  return 0;
}

static int read_dns(const char *target, char *output, size_t capacity) {
  if (!router_target(target))
    return -1;
  int count = state_read("dns", output, capacity);
  if (count >= 0)
    return count;
  if (errno != ENOENT)
    return -1;
  return snprintf(output, capacity,
                  "{\"dns1\":\"\",\"dns2\":\"\",\"forceIoTDns\":false,"
                  "\"forceGuestDns\":false}");
}
static int parse_dns(const struct json *json, int params,
                     struct dns_config *config) {
  const char *const keys[] = {"dns1", "dns2", "forceIoTDns", "forceGuestDns"};
  if (json_keys(json, params, keys, 4) ||
      settings_string(json, params, "dns1", config->first,
                      sizeof(config->first), false) < 0 ||
      settings_string(json, params, "dns2", config->second,
                      sizeof(config->second), false) < 0 ||
      settings_boolean(json, params, "forceIoTDns", &config->iot) ||
      settings_boolean(json, params, "forceGuestDns", &config->guest))
    return -1;
  return ((*config->first && !settings_ipv4(config->first) &&
           !settings_ipv6(config->first)) ||
          (*config->second && !settings_ipv4(config->second) &&
           !settings_ipv6(config->second)) ||
          (!*config->first && *config->second))
             ? -1
             : 0;
}
static const char *resolver_file(bool learned);
static int dns_prepare(const struct json *json, int params, const char *target,
                       const char *directory) {
  char adguard_enabled[8] = "";
  /* Replay restores the router resolver and saved zone policy. The
   * dnsmasq service still selects AdGuard exclusively for client queries.
   * Reject only conflicting interactive upstream edits. */
  if (!mgmt_boot_restore &&
      settings_read_file("/etc/adguard/enabled", adguard_enabled,
                         sizeof(adguard_enabled)) >= 0 && adguard_enabled[0] == '1')
    return -1;
  struct dns_config config = {0};
  char state[512], resolver[256];
  struct buffer b, r;
  if (!router_target(target) || parse_dns(json, params, &config))
    return -1;
  buffer_init(&b, state, sizeof(state));
  buffer_printf(&b, "{\"dns1\":");
  buffer_string(&b, config.first);
  buffer_printf(&b, ",\"dns2\":");
  buffer_string(&b, config.second);
  buffer_printf(&b, ",\"forceIoTDns\":%s,\"forceGuestDns\":%s}",
                config.iot ? "true" : "false", config.guest ? "true" : "false");
  buffer_init(&r, resolver, sizeof(resolver));
  if (*config.first)
    buffer_printf(&r, "nameserver %s\n", config.first);
  if (*config.second)
    buffer_printf(&r, "nameserver %s\n", config.second);
  return b.failed || r.failed ||
                 state_prepare("dns", directory, state, b.used) ||
                 settings_snapshot_file(directory, "network-old-resolv",
                                        resolver_file(false)) ||
                 settings_snapshot_file(directory, "network-old-manual",
                                        "/etc/resolv.manual") ||
                 settings_put(directory, "network-new-resolv", resolver, r.used,
                              0644)
             ? -1
             : 0;
}
static const char *resolver_file(bool learned) {
  if (!access("/run/persistent-config-v2",F_OK))
    return learned ? "/run/resolver/resolv.wan" : "/run/resolver/resolv.conf";
  return learned ? "/etc/resolv.wan" : "/etc/resolv.conf";
}
static int dns_apply(const char *target, const char *directory, bool rollback) {
  (void)target;
  if (state_apply("dns", directory, rollback))
    return -1;
  if (rollback) {
    if (settings_restore_file(directory, "network-old-resolv",
                              resolver_file(false)) ||
        settings_restore_file(directory, "network-old-manual",
                              "/etc/resolv.manual"))
      return -1;
  } else {
    char resolver[256];
    int count = settings_get(directory, "network-new-resolv", resolver,
                             sizeof(resolver));
    if (count < 0 ||
        platform_write("/etc/resolv.manual", resolver, (size_t)count, 0644))
      return -1;
    if (count) {
      if (platform_write(resolver_file(false), resolver, (size_t)count, 0644))
        return -1;
    } else {
      char learned[1024];
      int bytes =
          settings_read_file(resolver_file(true), learned, sizeof(learned));
      if (bytes < 0 && errno != ENOENT)
        return -1;
      if (platform_write(resolver_file(false), bytes < 0 ? "" : learned,
                         bytes < 0 ? 0 : (size_t)bytes, 0644))
        return -1;
    }
  }
  const char *const reload[] = {"/bin/s6-svc", "-h", "/run/service/dnsmasq",
                                NULL};
  return execute(reload) || policy_reconcile() ? -1 : 0;
}

static int read_ipv6(const char *target, char *output, size_t capacity) {
  if (!router_target(target))
    return -1;
  int count = state_read("ipv6", output, capacity);
  if (count < 0 && errno != ENOENT)
    return -1;
  return count >= 0
             ? count
             : snprintf(
                   output, capacity,
                   "{\"ipv6\":false,\"ipv6Mode\":\"prefix-delegation\",\"ra\":"
                   "false,\"wanAddress6\":\"\",\"wanGateway6\":\"\"}");
}
static int parse_ipv6(const struct json *json, int params,
                      struct ipv6_config *config) {
  const char *const keys[] = {"ipv6", "ipv6Mode", "ra", "wanAddress6",
                              "wanGateway6"};
  const char *const modes[] = {"prefix-delegation", "slaac", "static", "dhcp6", "pd-only"};
  if (allowed_keys(json, params, keys, 5) ||
      settings_boolean(json, params, "ipv6", &config->enabled) ||
      settings_boolean(json, params, "ra", &config->ra) ||
      settings_string(json, params, "ipv6Mode", config->mode,
                      sizeof(config->mode), true) < 0 ||
      !settings_enum(config->mode, modes, 5) ||
      settings_string(json, params, "wanAddress6", config->address,
                      sizeof(config->address), false) < 0 ||
      settings_string(json, params, "wanGateway6", config->gateway,
                      sizeof(config->gateway), false) < 0)
    return -1;
  if (!strcmp(config->mode, "static") && config->enabled &&
      (!settings_cidr(config->address, AF_INET6) ||
       !settings_ipv6(config->gateway)))
    return -1;
  if (strcmp(config->mode, "static") && (*config->address || *config->gateway))
    return -1;
  /* The page does not specify a LAN IPv6 prefix for static/SLAAC mode. Only
   * delegated prefixes can safely be advertised to the Home bridge. */
  if (config->ra &&
      (!config->enabled || (strcmp(config->mode, "prefix-delegation") && strcmp(config->mode, "pd-only"))))
    return -1;
  return 0;
}
static int ipv6_prepare(const struct json *json, int params, const char *target,
                        const char *directory) {
  struct ipv6_config config = {0};
  char state[512], client[512], wan[IFNAMSIZ], path[160], value[32];
  struct buffer b;
  if (!router_target(target) || parse_ipv6(json, params, &config) ||
      (config.enabled && policy_ipv6_allowed()) || wan_interface(wan))
    return -1;
  snprintf(path, sizeof(path), "/proc/sys/net/ipv6/conf/%s/accept_ra", wan);
  int count = read_small(path, value, sizeof(value));
  if (count < 1 ||
      settings_put(directory, "network-old-ra", value, (size_t)count, 0600))
    return -1;
  count = read_small("/proc/sys/net/ipv6/conf/all/forwarding", value,
                     sizeof(value));
  if (count < 1 || settings_put(directory, "network-old-forward6", value,
                                (size_t)count, 0600))
    return -1;
  buffer_init(&b, state, sizeof(state));
  buffer_printf(
      &b, "{\"ipv6\":%s,\"ipv6Mode\":", config.enabled ? "true" : "false");
  buffer_string(&b, config.mode);
  buffer_printf(&b,
                ",\"ra\":%s,\"wanAddress6\":", config.ra ? "true" : "false");
  buffer_string(&b, config.address);
  buffer_printf(&b, ",\"wanGateway6\":");
  buffer_string(&b, config.gateway);
  buffer_printf(&b, "}");
  if (b.failed || state_prepare("ipv6", directory, state, b.used))
    return -1;
  buffer_init(&b, client, sizeof(client));
  buffer_printf(&b, "ipv6only\nnoipv4\nnohook resolv.conf\ninterface %s\n",
                wan);
  if (!strcmp(config.mode, "prefix-delegation"))
    buffer_printf(&b, "ia_na 1\nia_pd 1 br0/0/64\n");
  else if (!strcmp(config.mode, "dhcp6"))
    buffer_printf(&b, "ia_na 1\n");
  else if (!strcmp(config.mode, "pd-only"))
    buffer_printf(&b, "ia_pd 1 br0/0/64\n");
  else
    buffer_printf(&b, "slaac private\n");
  const char *radvd = "interface br0 { AdvSendAdvert on; MinRtrAdvInterval 10; "
                      "MaxRtrAdvInterval 30; prefix ::/64 { AdvOnLink on; "
                      "AdvAutonomous on; }; };\n";
  return b.failed ||
                 settings_put(directory, "network-new-dhcp6", client, b.used,
                              0600) ||
                 settings_put(directory, "network-new-radvd", radvd,
                              strlen(radvd), 0600) ||
                 settings_snapshot_file(directory, "network-old-dhcp6",
                                        "/etc/dhcpcd-ui.conf") ||
                 settings_snapshot_file(directory, "network-old-radvd",
                                        "/etc/radvd-ui.conf")
             ? -1
             : 0;
}
static int sysctl_number(const char *path, const char *value) {
  int fd = fixed_open(path, O_WRONLY, 0);
  if (fd < 0)
    return -1;
  int result = full_write(fd, value, strlen(value));
  close_fd(&fd);
  return result;
}
static int ipv6_apply(const char *target, const char *directory,
                      bool rollback) {
  (void)target;
  if (service("dhcp6-wan", false) || service("radvd", false) ||
      state_apply("ipv6", directory, rollback))
    return -1;
  if (rollback) {
    if (settings_restore_file(directory, "network-old-dhcp6",
                              "/etc/dhcpcd-ui.conf") ||
        settings_restore_file(directory, "network-old-radvd",
                              "/etc/radvd-ui.conf"))
      return -1;
  } else if (settings_install(directory, "network-new-dhcp6",
                              "/etc/dhcpcd-ui.conf", 0600) ||
             settings_install(directory, "network-new-radvd",
                              "/etc/radvd-ui.conf", 0600))
    return -1;
  char state[512], wan[IFNAMSIZ], path[160];
  struct json json;
  struct ipv6_config config = {0};
  if (wan_interface(wan) || read_ipv6("router", state, sizeof(state)) < 0 ||
      json_parse(&json, state, strlen(state)) || parse_ipv6(&json, 0, &config))
    return -1;
  if (policy_reconcile())
    return -1;
  snprintf(path, sizeof(path), "/proc/sys/net/ipv6/conf/%s/accept_ra", wan);
  if (sysctl_number(path, config.enabled && strcmp(config.mode, "static")
                              ? "2\n"
                              : "0\n") ||
      sysctl_number("/proc/sys/net/ipv6/conf/all/forwarding",
                    config.enabled ? "1\n" : "0\n"))
    return -1;
  const char *const flush[] = {IP,  "-6",    "address", "flush", "dev",
                               wan, "scope", "global",  NULL};
  if (execute(flush))
    return -1;
  if (config.enabled && !strcmp(config.mode, "static")) {
    const char *const address[] = {
        IP, "-6", "address", "add", config.address, "dev", wan, NULL};
    const char *const route[] = {IP,        "-6",  "route",        "replace",
                                 "default", "via", config.gateway, "dev",
                                 wan,       NULL};
    if (execute(address) || execute(route))
      return -1;
  } else if (config.enabled && service("dhcp6-wan", true))
    return -1;
  if (config.ra && service("radvd", true))
    return -1;
  if (rollback) {
    char value[32];
    if (settings_get(directory, "network-old-ra", value, sizeof(value)) < 0 ||
        sysctl_number(path, value))
      return -1;
    if (settings_get(directory, "network-old-forward6", value, sizeof(value)) <
            0 ||
        sysctl_number("/proc/sys/net/ipv6/conf/all/forwarding", value))
      return -1;
  }
  return 0;
}

static bool route_interface(const char *name) {
  char wan[IFNAMSIZ];
  if (!strcmp(name, "br0") || !strcmp(name, "br-iot") ||
      !strcmp(name, "br-guest") || !strcmp(name, "tailscale0"))
    return true;
  if (!strncmp(name, "wg-ui", 5) && strlen(name) == 6 && name[5] >= '0' &&
      name[5] <= '3')
    return true;
  return !wan_interface(wan) && !strcmp(wan, name);
}
static int parse_routes(const struct json *json, int params,
                        struct routes_config *config) {
  const char *const keys[] = {"rows"};
  const char *const row_keys[] = {"id", "destination", "gateway", "iface",
                                  "metric"};
  int rows = json_get(json, params, "rows");
  if (json_keys(json, params, keys, 1) || rows < 0 ||
      json->t[rows].type != '[' || json->t[rows].count > ROUTE_MAX)
    return -1;
  for (int token = rows + 1; token < json->t[rows].next;
       token = json->t[token].next) {
    struct route_config *row = &config->rows[config->count];
    if (json_keys(json, token, row_keys, 5) ||
        settings_string(json, token, "id", row->id, sizeof(row->id), true) <
            0 ||
        settings_string(json, token, "destination", row->destination,
                        sizeof(row->destination), true) < 0 ||
        settings_string(json, token, "gateway", row->gateway,
                        sizeof(row->gateway), false) < 0 ||
        settings_string(json, token, "iface", row->interface,
                        sizeof(row->interface), true) < 0 ||
        settings_integer(json, token, "metric", 1, 65535, &row->metric) ||
        !route_interface(row->interface))
      return -1;
    for (const char *p = row->id; *p; p++)
      if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_')
        return -1;
    int family = strchr(row->destination, ':') ? AF_INET6 : AF_INET;
    if (!settings_cidr(row->destination, family) ||
        (*row->gateway && !(family == AF_INET ? settings_ipv4(row->gateway)
                                              : settings_ipv6(row->gateway))))
      return -1;
    for (unsigned i = 0; i < config->count; i++)
      if (!strcmp(row->id, config->rows[i].id) ||
          (!strcmp(row->destination, config->rows[i].destination) &&
           row->metric == config->rows[i].metric))
        return -1;
    config->count++;
  }
  return 0;
}
static int read_routes(const char *target, char *output, size_t capacity) {
  if (!router_target(target))
    return -1;
  int count = state_read("routes", output, capacity);
  if (count < 0 && errno != ENOENT)
    return -1;
  return count >= 0 ? count : snprintf(output, capacity, "{\"rows\":[]}");
}
static int routes_prepare(const struct json *json, int params,
                          const char *target, const char *directory) {
  struct routes_config config = {0};
  char candidate[6144], old[6144];
  if (!router_target(target) || parse_routes(json, params, &config) ||
      settings_copy_json(json, params, candidate, sizeof(candidate)) < 0 ||
      read_routes(target, old, sizeof(old)) < 0)
    return -1;
  return state_prepare("routes", directory, candidate, strlen(candidate)) ||
                 settings_put(directory, "network-old-routes", old, strlen(old),
                              0600)
             ? -1
             : 0;
}
static int route_update(const struct route_config *row, bool remove) {
  char metric[16];
  snprintf(metric, sizeof(metric), "%u", row->metric);
  const char *argv[20];
  unsigned n = 0;
  argv[n++] = IP;
  argv[n++] = strchr(row->destination, ':') ? "-6" : "-4";
  argv[n++] = "route";
  argv[n++] = remove ? "delete" : "add";
  argv[n++] = row->destination;
  if (*row->gateway) {
    argv[n++] = "via";
    argv[n++] = row->gateway;
  }
  argv[n++] = "dev";
  argv[n++] = row->interface;
  argv[n++] = "metric";
  argv[n++] = metric;
  argv[n++] = "proto";
  argv[n++] = "186";
  argv[n] = NULL;
  return execute(argv);
}
static int routes_apply(const char *target, const char *directory,
                        bool rollback) {
  (void)target;
  char source[6144], destination[6144];
  struct json json;
  struct routes_config old = {0}, next = {0};
  if (settings_get(directory, "network-old-routes", source, sizeof(source)) <
          0 ||
      settings_get(directory, "network-new-state", destination,
                   sizeof(destination)) < 0 ||
      json_parse(&json, source, strlen(source)) ||
      parse_routes(&json, 0, &old) ||
      json_parse(&json, destination, strlen(destination)) ||
      parse_routes(&json, 0, &next))
    return -1;
  /* Protocol 186 belongs exclusively to this adapter. A partially applied
   * candidate can therefore be cleared without touching system/DHCP routes. */
  const char *const clear4[] = {IP,      "-4",  "route", "flush",
                                "proto", "186", NULL};
  const char *const clear6[] = {IP,      "-6",  "route", "flush",
                                "proto", "186", NULL};
  if (execute(clear4) || execute(clear6))
    return -1;
  struct routes_config *desired = rollback ? &old : &next;
  for (unsigned i = 0; i < desired->count; i++)
    if (route_update(&desired->rows[i], false))
      return -1;
  return state_apply("routes", directory, rollback);
}

static int read_sqm(const char *target, char *output, size_t capacity) {
  if (!router_target(target))
    return -1;
  int count = state_read("sqm", output, capacity);
  if (count >= 0)
    return count;
  if (errno != ENOENT)
    return -1;
  char wan[IFNAMSIZ];
  struct buffer b;
  if (wan_interface(wan))
    return -1;
  buffer_init(&b, output, capacity);
  buffer_printf(&b, "{\"enabled\":false,\"algorithm\":\"cake\",\"interface\":");
  buffer_string(&b, wan);
  buffer_printf(&b, ",\"down\":90,\"up\":90,\"natAware\":true,\"overhead\":38,\"mpu\":84,\"diffserv\":\"diffserv4\",\"fairness\":\"hosts\"}");
  return b.failed ? -1 : (int)b.used;
}
static int parse_sqm(const struct json *json, int params,
                     struct sqm_config *config) {
  const char *const keys[] = {"enabled", "algorithm", "interface",
                              "down", "up", "natAware", "overhead", "mpu", "diffserv", "fairness"};
  char algorithm[8], wan[IFNAMSIZ];
  if (allowed_keys(json, params, keys, 10) ||
      settings_boolean(json, params, "enabled", &config->enabled) ||
      settings_boolean(json, params, "natAware", &config->nat) ||
      settings_string(json, params, "algorithm", algorithm, sizeof(algorithm),
                      true) < 0 ||
      strcmp(algorithm, "cake") ||
      settings_string(json, params, "interface", config->interface,
                      sizeof(config->interface), true) < 0 ||
      wan_interface(wan) || strcmp(config->interface, wan) ||
      settings_integer(json, params, "down", 1, 1000, &config->down) ||
      settings_integer(json, params, "up", 1, 1000, &config->up))
    return -1;
  /* Older confirmed records retain their previous Ethernet/diffserv4 policy. */
  config->overhead = 38;
  config->mpu = 84;
  strcpy(config->diffserv, "diffserv4");
  strcpy(config->fairness, "hosts");
  if ((json_get(json, params, "overhead") >= 0 &&
       settings_integer(json, params, "overhead", 0, 256, &config->overhead)) ||
      (json_get(json, params, "mpu") >= 0 &&
       settings_integer(json, params, "mpu", 0, 256, &config->mpu)) ||
      (json_get(json, params, "diffserv") >= 0 &&
       settings_string(json, params, "diffserv", config->diffserv, sizeof(config->diffserv), true) < 0) ||
      (json_get(json, params, "fairness") >= 0 &&
       settings_string(json, params, "fairness", config->fairness, sizeof(config->fairness), true) < 0))
    return -1;
  if (strcmp(config->diffserv, "besteffort") && strcmp(config->diffserv, "diffserv3") &&
      strcmp(config->diffserv, "diffserv4") && strcmp(config->diffserv, "diffserv8")) return -1;
  if (strcmp(config->fairness, "hosts") && strcmp(config->fairness, "flows") &&
      strcmp(config->fairness, "triple-isolate")) return -1;
  return 0;
}
int network_sqm_enabled(void) {
  char state[1024];
  struct json json;
  bool enabled;
  int length = state_read("sqm", state, sizeof(state));
  if (length < 0) return errno == ENOENT ? 0 : -1;
  if (json_parse(&json, state, (size_t)length) ||
      settings_boolean(&json, 0, "enabled", &enabled)) return -1;
  return enabled;
}
int network_sqm_restore_mode(int fallback) {
  char saved[8];
  int length = settings_read_file(NETWORK_STATE "sqm-offload", saved, sizeof(saved));
  if (length < 0 && errno == ENOENT) return fallback;
  return length == 2 && saved[0] >= '0' && saved[0] <= '5' && saved[1] == '\n' ? saved[0] - '0' : -2;
}
static int sqm_preflight(const char *interface) {
  if (mgmt_test)
    return 0;
  char output[4096], state[512];
  const char *const show[] = {TC, "qdisc", "show", "dev", interface, NULL};
  if (platform_run(show, NULL, 0, output, sizeof(output), 1500) < 0)
    return -1;
  bool owned = state_read("sqm", state, sizeof(state)) >= 0;
  if (!owned && if_nametoindex("ifb-mgmt"))
    return -1;
  for (const char *line = output; *line;) {
    char kind[32], handle[32];
    if (sscanf(line, "qdisc %31s %31s", kind, handle) != 2)
      return -1;
    if (strcmp(kind, "noqueue") && strcmp(kind, "pfifo_fast") &&
        !(owned && ((!strcmp(kind, "cake") && !strcmp(handle, "7f10:")) ||
                    (!strcmp(kind, "ingress") && !strcmp(handle, "ffff:")))))
      return -1;
    line = strchr(line, '\n');
    if (!line)
      break;
    line++;
  }
  return 0;
}
static int sqm_prepare(const struct json *json, int params, const char *target,
                       const char *directory) {
  struct sqm_config config = {0};
  char state[1024], old[1024];
  if (!router_target(target) || parse_sqm(json, params, &config) ||
      sqm_preflight(config.interface) ||
      settings_copy_json(json, params, state, sizeof(state)) < 0 ||
      read_sqm(target, old, sizeof(old)) < 0)
    return -1;
  if (settings_snapshot_file(directory, "sqm-old-offload", NETWORK_STATE "sqm-offload")) return -1;
  if (config.enabled && network_sqm_enabled() == 0 &&
      !(mgmt_boot_restore && network_sqm_restore_mode(-1) >= 0)) {
    int mode = settings_offload_current();
    if (mode < -1) return -1;
    char saved[] = {(char)('0' + (mode < 0 ? 4 : mode)), '\n'};
    if (settings_put(directory, "sqm-new-offload", saved, sizeof(saved), 0600)) return -1;
  }
  return state_prepare("sqm", directory, state, strlen(state)) ||
                 settings_put(directory, "network-old-sqm", old, strlen(old),
                              0600)
             ? -1
             : 0;
}
static int sqm_apply(const char *target, const char *directory, bool rollback) {
  (void)target;
  char state[1024], output[1024];
  struct json json;
  struct sqm_config config = {0};
  const char *name = rollback ? "network-old-sqm" : "network-new-state";
  if (settings_get(directory, name, state, sizeof(state)) < 0 ||
      json_parse(&json, state, strlen(state)) || parse_sqm(&json, 0, &config))
    return -1;
  if (rollback) {
    if (settings_restore_file(directory, "sqm-old-offload", NETWORK_STATE "sqm-offload")) return -1;
  } else {
    char saved[8];
    int count = settings_get(directory, "sqm-new-offload", saved, sizeof(saved));
    if (count >= 0 && settings_install(directory, "sqm-new-offload", NETWORK_STATE "sqm-offload", 0600)) return -1;
    if (count < 0 && errno != ENOENT) return -1;
  }
  if (config.enabled && settings_offload_quiesce()) return -1;
  /* Delete is idempotent when the qdisc is absent. Creation and configuration
   * below must succeed and are covered by the transaction rollback. */
  const char *const root_delete[] = {
      TC, "qdisc", "del", "dev", config.interface, "root", NULL};
  const char *const ingress_delete[] = {
      TC, "qdisc", "del", "dev", config.interface, "ingress", NULL};
  const char *const ifb_delete[] = {IP,    "link",     "delete",
                                    "dev", "ifb-mgmt", NULL};
  (void)execute(root_delete);
  (void)execute(ingress_delete);
  (void)execute(ifb_delete);
  if (config.enabled) {
    const char *const ifb[] = {IP,         "link", "add", "name",
                               "ifb-mgmt", "type", "ifb", NULL};
    const char *const ifb_up[] = {IP, "link", "set", "ifb-mgmt", "up", NULL};
    char down[24], up[24], overhead[16], mpu[16];
    snprintf(overhead, sizeof(overhead), "%u", config.overhead);
    snprintf(mpu, sizeof(mpu), "%u", config.mpu);
    snprintf(down, sizeof(down), "%umbit", config.down);
    snprintf(up, sizeof(up), "%umbit", config.up);
    const char *const egress[] = {TC,
                                  "qdisc",
                                  "replace",
                                  "dev",
                                  config.interface,
                                  "root",
                                  "handle",
                                  "7f10:",
                                  "cake",
                                  "bandwidth",
                                  up,
                                  config.diffserv,
                                  !strcmp(config.fairness,"hosts") ? "dual-srchost" : !strcmp(config.fairness,"flows") ? "flows" : "triple-isolate",
                                  config.nat ? "nat" : "nonat",
                                  "overhead", overhead, "mpu", mpu,
                                  NULL};
    const char *const ingress[] = {TC,      "qdisc",          "replace",
                                   "dev",   config.interface, "handle",
                                   "ffff:", "ingress",        NULL};
    const char *const redirect[] = {
        TC,         "filter",   "replace",  "dev",    config.interface,
        "parent",   "ffff:",    "protocol", "all",    "prio",
        "10",       "matchall", "action",   "mirred", "egress",
        "redirect", "dev",      "ifb-mgmt", NULL};
    const char *const shape[] = {
        TC,          "qdisc",        "replace",
        "dev", "ifb-mgmt", "root", "handle", "7f20:",
        "cake",      "bandwidth",    down,
        config.diffserv, !strcmp(config.fairness,"hosts") ? "dual-dsthost" : !strcmp(config.fairness,"flows") ? "flows" : "triple-isolate", config.nat ? "nat" : "nonat",
        "ingress", "overhead", overhead, "mpu", mpu, NULL};
    if (execute(ifb) || execute(ifb_up) || execute(egress) ||
        execute(ingress) || execute(redirect) || execute(shape))
      return -1;
    const char *const verify[] = {TC,    "qdisc",          "show",
                                  "dev", config.interface, NULL};
    int count = platform_run(verify, NULL, 0, output, sizeof(output), 2000);
    if (count < 0 || (!mgmt_test && (!strstr(output, "cake 7f10:") || !strstr(output,"ingress ffff:"))))
      return -1;
    const char *const verify_ifb[] = {TC, "qdisc", "show", "dev", "ifb-mgmt", NULL};
    if (platform_run(verify_ifb, NULL, 0, output, sizeof(output), 1500) < 0 ||
        (!mgmt_test && !strstr(output, "cake 7f20:"))) return -1;
  }
  if (!config.enabled && !mgmt_test) {
    const char *const verify[] = {TC,    "qdisc",          "show",
                                  "dev", config.interface, NULL};
    if (platform_run(verify, NULL, 0, output, sizeof(output), 1500) < 0 ||
        strstr(output, "cake") || strstr(output, "ingress") ||
        if_nametoindex("ifb-mgmt"))
      return -1;
  }
  return state_apply("sqm", directory, rollback);
}
const struct settings_adapter network_adapters[] = {
    {"wan", true, read_wan, wan_prepare, wan_apply, NULL},
    {"dns", true, read_dns, dns_prepare, dns_apply, NULL},
    {"ipv6", true, read_ipv6, ipv6_prepare, ipv6_apply, NULL},
    {"routes", true, read_routes, routes_prepare, routes_apply, NULL},
    {"sqm", true, read_sqm, sqm_prepare, sqm_apply, NULL}};
const size_t network_adapters_count =
    sizeof(network_adapters) / sizeof(network_adapters[0]);

int network_wan_uses_dhcp(void) {
  char state[2048], mode[8];
  int length = read_wan("router",state,sizeof(state));
  struct json json;
  if (length < 0 || json_parse(&json,state,(size_t)length) ||
      settings_string(&json,0,"wanMode",mode,sizeof(mode),true) < 0) return -1;
  return !strcmp(mode,"dhcp");
}
int network_forwarding_ready(void) {
  char state[2048];
  struct json json;
  struct ipv6_config config = {0};
  int length = read_ipv6("router", state, sizeof(state));
  if (length < 0 || json_parse(&json, state, (size_t)length) ||
      parse_ipv6(&json, 0, &config)) return -1;
  if (sysctl_number("/proc/sys/net/ipv4/ip_forward", "1\n") ||
      sysctl_number("/proc/sys/net/ipv6/conf/all/forwarding", config.enabled ? "1\n" : "0\n")) return -1;
  return 0;
}
int network_start_confirmed(void) {
  char state[2048], mode[8];
  int length = read_wan("router",state,sizeof(state));
  struct json json;
  if (length < 0 || json_parse(&json,state,(size_t)length) ||
      settings_string(&json,0,"wanMode",mode,sizeof(mode),true) < 0) return -1;
  if (!strcmp(mode,"pppoe") && service("ppp-wan",true)) return -1;
  length = state_read("ipv6",state,sizeof(state));
  if (length >= 0) {
    struct ipv6_config config;
    if (json_parse(&json,state,(size_t)length) || parse_ipv6(&json,0,&config)) return -1;
    if ((config.enabled && strcmp(config.mode,"static") && service("dhcp6-wan",true)) ||
        (config.ra && service("radvd",true))) return -1;
  } else if (errno != ENOENT) return -1;
  return 0;
}

/* Root-only reconnect callback. Reapply confirmed enabled policy after a WAN
 * device is recreated. DHCP renewals with intact qdiscs leave counters alone. */
int network_sqm_reconcile(void) {
  if (network_sqm_enabled() <= 0) return network_sqm_enabled() < 0 ? -1 : 0;
  char state[1024], output[2048], wan[IFNAMSIZ];
  if (wan_interface(wan) || state_read("sqm",state,sizeof(state)) < 0 || settings_offload_quiesce()) return -1;
  const char *const show[] = {TC,"qdisc","show","dev",wan,NULL};
  const char *const ifb[] = {TC,"qdisc","show","dev","ifb-mgmt",NULL};
  if (platform_run(show,NULL,0,output,sizeof(output),1500) >= 0 && strstr(output,"cake 7f10:") && strstr(output,"ingress ffff:") &&
      platform_run(ifb,NULL,0,output,sizeof(output),1500) >= 0 && strstr(output,"cake 7f20:")) return 0;
  if (sqm_preflight(wan)) return -1;
  const char *directory = RUNTIME "/mgmtd/sqm-reconnect";
  char full[768]; path_name(full,sizeof(full),directory);
  if (mkdir(full,0700) && errno != EEXIST) return -1;
  if (settings_put(directory,"network-new-state",state,strlen(state),0600)) return -1;
  return sqm_apply("router",directory,false);
}
int network_sqm_status(char *output, size_t capacity) {
  char wan[IFNAMSIZ], upload[4096] = "", download[4096] = "";
  if (wan_interface(wan)) return -1;
  const char *const up[] = {TC,"-s","qdisc","show","dev",wan,NULL};
  const char *const down[] = {TC,"-s","qdisc","show","dev","ifb-mgmt",NULL};
  bool up_ok = platform_run(up,NULL,0,upload,sizeof(upload),1500) >= 0;
  bool down_ok = platform_run(down,NULL,0,download,sizeof(download),1500) >= 0;
  bool active = up_ok && down_ok && strstr(upload,"cake 7f10:") && strstr(upload,"ingress ffff:") && strstr(download,"cake 7f20:");
  int offload = settings_offload_current();
  struct buffer b; buffer_init(&b,output,capacity);
  buffer_printf(&b,"{\"enabled\":%s,\"active\":%s,\"offloadMode\":%d,\"bypassPrevented\":%s,\"interface\":",network_sqm_enabled() > 0 ? "true" : "false",active ? "true" : "false",offload,offload == 4 || offload == -1 ? "true" : "false");
  buffer_string(&b,wan);
  buffer_printf(&b,",\"uploadAvailable\":%s,\"downloadAvailable\":%s,\"upload\":",up_ok ? "true" : "false",down_ok ? "true" : "false");
  buffer_string(&b,upload); buffer_printf(&b,",\"download\":"); buffer_string(&b,download);
  buffer_printf(&b,"}"); return b.failed ? -1 : (int)b.used;
}
