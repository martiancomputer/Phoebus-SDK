/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "policy.h"
#include "administration.h"
#include "platform.h"
#include "vpn.h"
#include "wireless.h"
#include "ipsec-config.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <stdarg.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define POLICY_STATE RUNTIME "/mgmtd/policy.json"
#define DEVICES_MAX 16
#define RULES_MAX 8
#define RULES_TOTAL 16
#define FORWARDS_MAX 16
#define POLICY_TEXT 32768
#include "access.h"
static const char *const zone_names[] = {"home", "iot", "guest"};
struct device_rule {
  char id[33], direction[9], action[6], kind[7], target[254], protocol[5],
      port[6];
  bool enabled;
};
struct device_policy {
  char mac[18], ip[16], zone[6], via[10], mode[8], exit_node[16];
  bool blocked, reserved, fail_closed;
  unsigned count;
  struct device_rule rules[RULES_MAX];
};
struct port_forward {
  char id[33], name[65], protocol[4], ip[16];
  unsigned external, internal;
  bool enabled;
};
struct policy_model {
  unsigned count, forward_count;
  struct device_policy devices[DEVICES_MAX];
  struct port_forward forwards[FORWARDS_MAX];
};
extern bool tailscale_exit_matches(const char *ip);
extern int tailscale_home_route(char *output, size_t capacity);

static int command(const char *const argv[], const char *input, size_t size) {
  char output[4096];
  return platform_run(argv, input, size, output, sizeof(output), 3000) < 0 ? -1
                                                                           : 0;
}
static int restart(const char *name) {
  char path[96];
  snprintf(path, sizeof(path), "/run/service/%s", name);
  const char *const argv[] = {"/bin/s6-svc", "-r", path, NULL};
  return command(argv, NULL, 0);
}
static bool identifier(const char *value) {
  if (!*value)
    return false;
  for (const unsigned char *p = (const unsigned char *)value; *p; p++)
    if (!isalnum(*p) && *p != '-' && *p != '_')
      return false;
  return true;
}
static bool mac_address(const char *value) {
  unsigned bytes[6];
  return settings_mac(value) &&
         sscanf(value, "%x:%x:%x:%x:%x:%x", bytes, bytes + 1, bytes + 2,
                bytes + 3, bytes + 4, bytes + 5) == 6 &&
         !(bytes[0] & 1) &&
         (bytes[0] | bytes[1] | bytes[2] | bytes[3] | bytes[4] | bytes[5]);
}
static void lower_mac(char *value) {
  for (; *value; value++)
    *value = (char)tolower((unsigned char)*value);
}
static bool in_zone(const char *ip, const char *zone) {
  char gateway[16];
  unsigned prefix;
  struct in_addr a, g;
  if (wireless_zone_network(zone, gateway, sizeof(gateway), &prefix) ||
      inet_pton(AF_INET, ip, &a) != 1 || inet_pton(AF_INET, gateway, &g) != 1 ||
      prefix < 1 || prefix > 30)
    return false;
  uint32_t mask = UINT32_MAX << (32 - prefix), host = ntohl(a.s_addr),
           network = ntohl(g.s_addr) & mask;
  return (host & mask) == network && host > network &&
         host < (network | ~mask) && host != ntohl(g.s_addr);
}
/* One bounded read per zone per refresh. Reuse the same validated
 * snapshot for every device. Never infer a DHCP binding from ARP. */
struct lease_binding {
  unsigned char mac[6];
  char ip[16], zone[6];
  struct in_addr prior;
  bool reassigned;
};
static int collect_bindings(struct lease_binding *bindings, unsigned count,
                            const struct device_policy *claim) {
  struct in_addr address;
  unsigned owner[6];
  if (claim && (inet_pton(AF_INET, claim->ip, &address) != 1 ||
                sscanf(claim->mac, "%x:%x:%x:%x:%x:%x", owner, owner+1, owner+2,
                       owner+3, owner+4, owner+5) != 6)) return -1;
  time_t now = time(NULL);
  if (now < 0) return -1;
  for (unsigned z = 0; z < 3; z++) {
    char path[96];
    snprintf(path, sizeof(path), z ? "/var/lib/misc/udhcpd-%s.leases"
                                   : "/var/lib/misc/udhcpd.leases", zone_names[z]);
    unsigned char bytes[8 + 36 * 256 + 1];
    int fd = fixed_open(path, O_RDONLY | O_NONBLOCK, 0);
    if (fd < 0 && errno == ENOENT) continue;
    struct stat st;
    bool safe = fd >= 0 && !fstat(fd, &st) && S_ISREG(st.st_mode) &&
                st.st_uid == (mgmt_test ? geteuid() : 0) && !(st.st_mode & 0022);
    ssize_t n = safe ? read(fd, bytes, sizeof(bytes)) : -1;
    close_fd(&fd);
    if (!n) continue;
    if (n < 8 || n != st.st_size || n == sizeof(bytes) || (n-8)%36) return -1;
    uint64_t written = 0;
    for (unsigned i = 0; i < 8; i++) written = (written << 8) | bytes[i];
    if (written > (uint64_t)now) {
      if (claim) return -1;
      continue;
    }
    for (size_t at = 8; at < (size_t)n; at += 36) {
      uint32_t remaining;
      memcpy(&remaining, bytes + at, sizeof(remaining));
      if (ntohl(remaining) <= (uint64_t)now - written) continue;
      if (claim && !memcmp(&address.s_addr, bytes + at + 4, 4)) {
        for (unsigned i = 0; i < 6; i++)
          if (bytes[at + 8 + i] != owner[i]) return 1;
      }
      /* BusyBox also records address probes with no client MAC. These
       * may veto reservations above but cannot supersede a device. */
      if ((bytes[at + 8] & 1) || !memcmp(bytes + at + 8, (unsigned char[6]){0}, 6))
        continue;
      for (unsigned i = 0; i < count; i++) {
        struct lease_binding *binding = &bindings[i];
        if (memcmp(binding->mac, bytes + at + 8, 6)) {
          if (binding->prior.s_addr && !memcmp(bytes + at + 4, &binding->prior, 4))
            binding->reassigned = true;
          continue;
        }
        if (*binding->ip) {
          struct in_addr bound;
          if (strcmp(binding->zone, zone_names[z]) ||
              inet_pton(AF_INET, binding->ip, &bound) != 1 ||
              memcmp(&bound.s_addr, bytes + at + 4, 4)) return -1;
          continue;
        }
        if (!inet_ntop(AF_INET, bytes + at + 4, binding->ip, sizeof(binding->ip)) ||
            !in_zone(binding->ip, zone_names[z])) return -1;
        strcpy(binding->zone, zone_names[z]);
      }
    }
  }
  return 0;
}
/* ARP can veto a claim. It must never authorize a change of identity. */
static int reservation_conflict(const struct device_policy *claim) {
  int rc = collect_bindings(NULL, 0, claim);
  if (rc) return rc;
  char bridge[IFNAMSIZ];
  if (wireless_zone_bridge(claim->zone, bridge, sizeof(bridge))) return -1;
  int fd = fixed_open("/proc/net/arp", O_RDONLY, 0);
  if (fd < 0) return -1;
  FILE *arp = fdopen(fd, "r");
  if (!arp) { close_fd(&fd); return -1; }
  char line[256];
  unsigned lines = 0;
  while (fgets(line, sizeof(line), arp)) {
    char ip[16], mac[18], iface[IFNAMSIZ];
    unsigned type, flags;
    if (++lines > 4096 || !strchr(line, '\n')) { rc = -1; break; }
    if (sscanf(line, "%15s %x %x %17s %*s %15s", ip, &type, &flags, mac, iface) == 5 &&
        type == 1 && (flags & 2) && !strcmp(iface, bridge) &&
        !strcmp(ip, claim->ip) && strcasecmp(mac, claim->mac)) {
      rc = 1;
      break;
    }
  }
  if (!lines || ferror(arp)) rc = -1;
  fclose(arp);
  return rc;
}
static int lease_identity(const char *mac, char ip[16], char zone[6], bool dhcp_only) {
  struct lease_binding binding = {0};
  unsigned requested[6];
  if (!mac_address(mac) ||
      sscanf(mac, "%x:%x:%x:%x:%x:%x", requested, requested + 1, requested + 2,
             requested + 3, requested + 4, requested + 5) != 6) return -1;
  for (unsigned i = 0; i < 6; i++) binding.mac[i] = requested[i];
  if (collect_bindings(&binding, 1, NULL)) return -1;
  if (*binding.ip) {
    strcpy(ip, binding.ip);
    strcpy(zone, binding.zone);
    return 0;
  }
  if (dhcp_only) return -1;
  /* Static LAN clients may be present without any DHCP lease. Resolve only
   * complete Ethernet neighbors on a configured LAN bridge and subnet. */
  char neighbors[16384];
  /* procfs reports a zero file size. Use the bounded stream reader rather
   * than the sized private-configuration reader. */
  if (read_small("/proc/net/arp", neighbors, sizeof(neighbors)) > 0) {
    char *save;
    for (char *line = strtok_r(neighbors, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
      char address[16], observed_mac[18], mask[32], interface[IFNAMSIZ];
      unsigned type, flags, observed[6];
      if (sscanf(line, "%15s %x %x %17s %31s %15s", address, &type, &flags,
                 observed_mac, mask, interface) != 6 ||
          type != 1 || !(flags & 2) ||
          sscanf(observed_mac, "%2x:%2x:%2x:%2x:%2x:%2x", observed,
                 observed + 1, observed + 2, observed + 3, observed + 4,
                 observed + 5) != 6 ||
          memcmp(observed, requested, sizeof(requested)))
        continue;
      for (unsigned z = 0; z < 3; z++) {
        char bridge[IFNAMSIZ];
        if (!wireless_zone_bridge(zone_names[z], bridge, sizeof(bridge)) &&
            !strcmp(interface, bridge) && in_zone(address, zone_names[z])) {
          strcpy(ip, address);
          strcpy(zone, zone_names[z]);
          return 0;
        }
      }
    }
  }
  return -1;
}
static int parse_rule(const struct json *j, int object,
                      struct device_rule *rule) {
  const char *const keys[] = {"id",     "direction", "action", "kind",
                              "target", "protocol",  "port",   "enabled"};
  const char *const directions[] = {"inbound", "outbound"},
                    *const actions[] = {"allow", "deny"},
                    *const kinds[] = {"ip", "cidr", "domain", "client"},
                    *const protocols[] = {"tcp", "udp", "icmp", "any"};
  memset(rule, 0, sizeof(*rule));
  if (json_keys(j, object, keys, 8) ||
      settings_string(j, object, "id", rule->id, sizeof(rule->id), true) < 0 ||
      !identifier(rule->id) ||
      settings_string(j, object, "direction", rule->direction,
                      sizeof(rule->direction), true) < 0 ||
      !settings_enum(rule->direction, directions, 2) ||
      settings_string(j, object, "action", rule->action, sizeof(rule->action),
                      true) < 0 ||
      !settings_enum(rule->action, actions, 2) ||
      settings_string(j, object, "kind", rule->kind, sizeof(rule->kind), true) <
          0 ||
      !settings_enum(rule->kind, kinds, 4) ||
      settings_string(j, object, "target", rule->target, sizeof(rule->target),
                      true) < 0 ||
      settings_string(j, object, "protocol", rule->protocol,
                      sizeof(rule->protocol), true) < 0 ||
      !settings_enum(rule->protocol, protocols, 4) ||
      settings_string(j, object, "port", rule->port, sizeof(rule->port), true) <
          0 ||
      settings_boolean(j, object, "enabled", &rule->enabled))
    return -1;
  if (strcmp(rule->port, "*")) {
    unsigned port;
    if (settings_integer(j, object, "port", 1, 65535, &port) ||
        (!strcmp(rule->protocol, "icmp") || !strcmp(rule->protocol, "any")))
      return -1;
  }
  if (!strcmp(rule->kind, "client")) {
    if (!mac_address(rule->target) || strcmp(rule->direction,"outbound") ||
        strcmp(rule->action,"allow")) return -1;
    lower_mac(rule->target);
    return 0;
  }
  if (!strcmp(rule->kind, "domain")) {
    const char *domain = rule->target;
    if (!strncmp(domain, "*.", 2))
      domain += 2;
    if (!settings_hostname(domain) || strchr(domain, ':'))
      return -1;
  } else if (!settings_ipv4(rule->target) &&
             !settings_cidr(rule->target, AF_INET))
    return -1;
  return 0;
}
static void rule_json(struct buffer *b, const struct device_rule *rule,
                      const char *mac) {
  buffer_printf(b, "{\"id\":");
  buffer_string(b, rule->id);
  if (mac) {
    buffer_printf(b, ",\"device\":");
    buffer_string(b, mac);
  }
  buffer_printf(b, ",\"direction\":");
  buffer_string(b, rule->direction);
  buffer_printf(b, ",\"action\":");
  buffer_string(b, rule->action);
  buffer_printf(b, ",\"kind\":");
  buffer_string(b, rule->kind);
  buffer_printf(b, ",\"target\":");
  buffer_string(b, rule->target);
  buffer_printf(b, ",\"protocol\":");
  buffer_string(b, rule->protocol);
  buffer_printf(b, ",\"port\":");
  buffer_string(b, rule->port);
  buffer_printf(b, ",\"enabled\":%s}", rule->enabled ? "true" : "false");
}
static int parse_rules(const struct json *j, int array,
                       struct device_policy *device) {
  if (array < 0 || j->t[array].type != '[' || j->t[array].count > RULES_MAX)
    return -1;
  device->count = 0;
  for (int token = array + 1; token < j->t[array].next;
       token = j->t[token].next) {
    if (device->count >= RULES_MAX ||
        parse_rule(j, token, &device->rules[device->count]))
      return -1;
    for (unsigned i = 0; i < device->count; i++)
      if (!strcmp(device->rules[i].id, device->rules[device->count].id))
        return -1;
    device->count++;
  }
  return 0;
}
static int parse_forward(const struct json *j, int object,
                         struct port_forward *value) {
  const char *const keys[] = {"id",       "name",       "protocol",
                              "external", "internalIp", "internalPort",
                              "enabled"};
  const char *const protocols[] = {"tcp", "udp"};
  memset(value, 0, sizeof(*value));
  return json_keys(j, object, keys, 7) ||
                 settings_string(j, object, "id", value->id, sizeof(value->id),
                                 true) < 0 ||
                 !identifier(value->id) ||
                 settings_string(j, object, "name", value->name,
                                 sizeof(value->name), true) < 0 ||
                 settings_string(j, object, "protocol", value->protocol,
                                 sizeof(value->protocol), true) < 0 ||
                 !settings_enum(value->protocol, protocols, 2) ||
                 settings_integer(j, object, "external", 1, 65535,
                                  &value->external) ||
                 settings_integer(j, object, "internalPort", 1, 65535,
                                  &value->internal) ||
                 settings_string(j, object, "internalIp", value->ip,
                                 sizeof(value->ip), true) < 0 ||
                 !in_zone(value->ip, "home") ||
                 settings_boolean(j, object, "enabled", &value->enabled)
             ? -1
             : 0;
}
static void forward_json(struct buffer *b, const struct port_forward *value) {
  buffer_printf(b, "{\"id\":");
  buffer_string(b, value->id);
  buffer_printf(b, ",\"name\":");
  buffer_string(b, value->name);
  buffer_printf(b, ",\"protocol\":");
  buffer_string(b, value->protocol);
  buffer_printf(b, ",\"external\":%u,\"internalIp\":", value->external);
  buffer_string(b, value->ip);
  buffer_printf(b, ",\"internalPort\":%u,\"enabled\":%s}", value->internal,
                value->enabled ? "true" : "false");
}
static int parse_forwards(const struct json *j, int array,
                          struct policy_model *model) {
  if (array < 0 || j->t[array].type != '[' || j->t[array].count > FORWARDS_MAX)
    return -1;
  model->forward_count = 0;
  for (int token = array + 1; token < j->t[array].next;
       token = j->t[token].next) {
    struct port_forward *value = &model->forwards[model->forward_count];
    if (model->forward_count >= FORWARDS_MAX || parse_forward(j, token, value))
      return -1;
    for (unsigned i = 0; i < model->forward_count; i++)
      if (!strcmp(model->forwards[i].id, value->id) ||
          (model->forwards[i].external == value->external &&
           !strcmp(model->forwards[i].protocol, value->protocol)))
        return -1;
    model->forward_count++;
  }
  return 0;
}
static int parse_route(const struct json *j, int object,
                       struct device_policy *device) {
  const char *const ways[] = {"direct", "wg-ui0", "wg-ui1",
                              "wg-ui2", "wg-ui3", "tailscale"},
                    *const modes[] = {"all", "allowed"};
  return settings_string(j, object, "via", device->via, sizeof(device->via),
                         true) < 0 ||
                 !settings_enum(device->via, ways, 6) ||
                 settings_string(j, object, "mode", device->mode,
                                 sizeof(device->mode), true) < 0 ||
                 !settings_enum(device->mode, modes, 2) ||
                 settings_boolean(j, object, "failClosed",
                                  &device->fail_closed) ||
                 settings_string(j, object, "exitNode", device->exit_node,
                                 sizeof(device->exit_node), false) < 0 ||
                 (*device->exit_node && !settings_ipv4(device->exit_node))
             ? -1
             : 0;
}
static int model_json(const struct policy_model *model, char *output,
                      size_t capacity) {
  struct buffer b;
  buffer_init(&b, output, capacity);
  buffer_printf(&b, "{\"devices\":[");
  for (unsigned i = 0; i < model->count; i++) {
    const struct device_policy *d = &model->devices[i];
    buffer_printf(&b, "%s{\"mac\":", i ? "," : "");
    buffer_string(&b, d->mac);
    buffer_printf(&b, ",\"ip\":");
    buffer_string(&b, d->ip);
    buffer_printf(&b, ",\"zone\":");
    buffer_string(&b, d->zone);
    buffer_printf(&b, ",\"blocked\":%s,\"reserved\":%s,\"via\":",
                  d->blocked ? "true" : "false",
                  d->reserved ? "true" : "false");
    buffer_string(&b, d->via);
    buffer_printf(&b, ",\"mode\":");
    buffer_string(&b, d->mode);
    buffer_printf(&b, ",\"failClosed\":%s,\"exitNode\":",
                  d->fail_closed ? "true" : "false");
    buffer_string(&b, d->exit_node);
    buffer_printf(&b, ",\"rules\":[");
    for (unsigned r = 0; r < d->count; r++) {
      if (r)
        buffer_printf(&b, ",");
      rule_json(&b, &d->rules[r], NULL);
    }
    buffer_printf(&b, "]}");
  }
  buffer_printf(&b, "],\"forwards\":[");
  for (unsigned i = 0; i < model->forward_count; i++) {
    if (i)
      buffer_printf(&b, ",");
    forward_json(&b, &model->forwards[i]);
  }
  buffer_printf(&b, "]}");
  return b.failed ? -1 : (int)b.used;
}
static int load_model(struct policy_model *model) {
  memset(model, 0, sizeof(*model));
  char *text = calloc(1, POLICY_TEXT + 1);
  struct json *j = calloc(1, sizeof(*j));
  if (!text || !j) {
    free(text);
    free(j);
    return -1;
  }
  int count = settings_read_file(POLICY_STATE, text, POLICY_TEXT + 1),
      result = -1;
  if (count < 0) {
    char resolved[768];
    struct stat st;
    path_name(resolved, sizeof(resolved), POLICY_STATE);
    if (lstat(resolved, &st) && errno == ENOENT)
      result = 0;
    goto done;
  }
  if (json_parse(j, text, (size_t)count))
    goto done;
  int devices = json_get(j, 0, "devices"),
      forwards = json_get(j, 0, "forwards");
  if (devices < 0 || j->t[devices].type != '[' ||
      j->t[devices].count > DEVICES_MAX || parse_forwards(j, forwards, model))
    goto done;
  unsigned total = 0;
  for (int at = devices + 1; at < j->t[devices].next; at = j->t[at].next) {
    if (model->count >= DEVICES_MAX)
      goto done;
    struct device_policy *d = &model->devices[model->count];
    if (settings_string(j, at, "mac", d->mac, sizeof(d->mac), true) < 0 ||
        !mac_address(d->mac) ||
        json_get(j, at, "ip") < 0 ||
        settings_string(j, at, "ip", d->ip, sizeof(d->ip), false) < 0 ||
        settings_string(j, at, "zone", d->zone, sizeof(d->zone), true) < 0 ||
        !settings_enum(d->zone, zone_names, 3) || (*d->ip && !in_zone(d->ip, d->zone)) ||
        settings_boolean(j, at, "blocked", &d->blocked) ||
        settings_boolean(j, at, "reserved", &d->reserved) || (d->reserved && !*d->ip) ||
        parse_route(j, at, d) || parse_rules(j, json_get(j, at, "rules"), d))
      goto done;
    lower_mac(d->mac);
    for (unsigned i = 0; i < model->count; i++)
      if (!strcmp(model->devices[i].mac, d->mac) ||
          (*d->ip && !strcmp(model->devices[i].ip, d->ip)))
        goto done;
    total += d->count;
    if (total > RULES_TOTAL)
      goto done;
    model->count++;
  }
  result = 0;
done:
  free(text);
  free(j);
  return result;
}
static struct device_policy *find_device(struct policy_model *model,
                                         const char *mac, bool create) {
  for (unsigned i = 0; i < model->count; i++)
    if (!strcasecmp(model->devices[i].mac, mac)) {
      struct device_policy *device = &model->devices[i];
      char current_ip[16], current_zone[6];
      if (!device->reserved && !lease_identity(mac, current_ip, current_zone, !*device->ip) &&
          !strcmp(device->zone, current_zone))
        strcpy(device->ip, current_ip);
      return device;
    }
  if (!create || model->count >= DEVICES_MAX)
    return NULL;
  struct device_policy *device = &model->devices[model->count];
  if (!mac_address(mac) || lease_identity(mac, device->ip, device->zone, false))
    return NULL;
  strcpy(device->mac, mac);
  lower_mac(device->mac);
  strcpy(device->via, "direct");
  strcpy(device->mode, "all");
  model->count++;
  return device;
}

static int policy_read_component(const char *component, const char *target,
                                 char *output, size_t capacity) {
  struct policy_model *model = calloc(1, sizeof(*model));
  if (!model)
    return -1;
  int result = -1;
  if (load_model(model))
    goto done;
  struct buffer b;
  buffer_init(&b, output, capacity);
  struct device_policy *d = NULL;
  if (strcmp(target, "router")) {
    d = find_device(model, target, true);
    if (!d)
      goto done;
  }
  if (!strcmp(component, "forward") && !strcmp(target, "router")) {
    buffer_printf(&b, "{\"forwards\":[");
    for (unsigned i = 0; i < model->forward_count; i++) {
      if (i)
        buffer_printf(&b, ",");
      forward_json(&b, &model->forwards[i]);
    }
    buffer_printf(&b, "]}");
  } else if (!strcmp(component, "rules")) {
    buffer_printf(&b, "{\"rules\":[");
    unsigned n = 0;
    for (unsigned i = 0; i < model->count; i++)
      if (!d || d == &model->devices[i])
        for (unsigned r = 0; r < model->devices[i].count; r++) {
          if (n++)
            buffer_printf(&b, ",");
          rule_json(&b, &model->devices[i].rules[r],
                    d ? NULL : model->devices[i].mac);
        }
    buffer_printf(&b, "],\"domainAddressLimit\":256,\"domainTtlSeconds\":300}");
  } else if (!strcmp(component, "deviceblock") && d)
    buffer_printf(&b, "{\"blocked\":%s}", d->blocked ? "true" : "false");
  else if (!strcmp(component, "reserve") && d) {
    buffer_printf(&b,
                  "{\"customAddress\":true,\"reserved\":%s,\"ip\":", d->reserved ? "true" : "false");
    buffer_string(&b, d->ip);
    buffer_printf(&b, "}");
  } else if (!strcmp(component, "device-route") && d) {
    buffer_printf(&b, "{\"via\":");
    buffer_string(&b, d->via);
    buffer_printf(&b, ",\"mode\":");
    buffer_string(&b, d->mode);
    buffer_printf(&b, ",\"failClosed\":%s,\"exitNode\":",
                  d->fail_closed ? "true" : "false");
    buffer_string(&b, d->exit_node);
    buffer_printf(&b, "}");
  } else
    goto done;
  result = b.failed ? -1 : (int)b.used;
done:
  free(model);
  return result;
}

/* Only the explicit client rule can cross a zone boundary. Resolve the
 * destination through the reservation on every replay and lease refresh. */
static const struct device_policy *client_target(const struct policy_model *model,
                                                const struct device_policy *source,
                                                const char *mac) {
  for (unsigned i = 0; i < model->count; ++i) {
    const struct device_policy *peer = model->devices + i;
    if (!strcasecmp(peer->mac, mac) && peer->reserved && !peer->blocked &&
        !source->blocked && strcmp(peer->zone, source->zone))
      return peer;
  }
  return NULL;
}

static bool restricted_home(const struct policy_model *model) {
  for (unsigned i = 0; i < model->count; i++) {
    const struct device_policy *device = &model->devices[i];
    if (!strcmp(device->zone, "home") &&
        (device->blocked || device->count || strcmp(device->via, "direct")))
      return true;
  }
  return false;
}
int policy_ipv6_allowed(void) {
  struct policy_model *model = calloc(1, sizeof(*model));
  if (!model)
    return -1;
  int result = !load_model(model) && !restricted_home(model) ? 0 : -1;
  free(model);
  return result;
}
static bool home_ipv6_forwarding_active(void) {
  char value[32];
  int size = read_small("/proc/sys/net/ipv6/conf/all/forwarding", value,
                        sizeof(value));
  if (size < 0)
    return errno != ENOENT;
  if (size < 1 || (value[0] != '0' && value[0] != '1'))
    return true;
  if (value[0] == '0')
    return false;

  /* Tailscale exit service enables global forwarding independently of Home.
   * Retain the IPv6 policy guard when routed Home IPv6 is actually enabled. */
  char config[1024];
  int length = settings_read_file(RUNTIME "/mgmtd/network-ipv6.json", config,
                                  sizeof(config));
  if (length >= 0) {
    struct json json;
    bool enabled;
    if (json_parse(&json, config, (size_t)length) ||
        settings_boolean(&json, 0, "ipv6", &enabled) || enabled)
      return true;
  } else if (errno != ENOENT)
    return true;

  char addresses[8192];
  length = read_small("/proc/net/if_inet6", addresses, sizeof(addresses));
  if (length < 0)
    return errno != ENOENT;
  for (char *line = addresses; *line;) {
    char address[33], interface[IFNAMSIZ];
    unsigned index, prefix, scope, flags;
    if (sscanf(line, "%32s %x %x %x %x %15s", address, &index, &prefix,
               &scope, &flags, interface) != 6)
      return true;
    if (!strcmp(interface, "br0") && scope == 0)
      return true;
    char *end = strchr(line, '\n');
    if (!end)
      break;
    line = end + 1;
  }
  return false;
}

static int refresh_lease_addresses(struct policy_model *model);

static int policy_prepare_component(const char *component, const struct json *j,
                                    int params, const char *target,
                                    const char *directory) {
  struct policy_model *model = calloc(1, sizeof(*model));
  char *text = calloc(1, POLICY_TEXT + 1);
  if (!model || !text) {
    free(model);
    free(text);
    return -1;
  }
  int result = -1;
  if (load_model(model) ||
      settings_snapshot_file(directory, "policy-state", POLICY_STATE))
    goto done;
  struct device_policy *d = NULL;
  if (strcmp(target, "router")) {
    d = find_device(model, target, true);
    if (!d)
      goto done;
  }
  if (!strcmp(component, "forward") && !strcmp(target, "router")) {
    const char *const keys[] = {"forwards"};
    if (json_keys(j, params, keys, 1) ||
        parse_forwards(j, json_get(j, params, "forwards"), model))
      goto done;
  } else if (!strcmp(component, "rules") && d) {
    const char *const keys[] = {"rules"};
    if (json_keys(j, params, keys, 1) ||
        parse_rules(j, json_get(j, params, "rules"), d))
      goto done;
    for (unsigned i=0; i<d->count; ++i) {
      const struct device_rule *rule=d->rules+i;
      if (rule->enabled && !strcmp(rule->kind,"client") &&
          !client_target(model,d,rule->target)) goto done;
    }
  } else if (!strcmp(component, "deviceblock") && d) {
    const char *const keys[] = {"blocked"};
    if (json_keys(j, params, keys, 1) ||
        settings_boolean(j, params, "blocked", &d->blocked))
      goto done;
  } else if (!strcmp(component, "reserve") && d) {
    const char *const keys[] = {"reserved", "ip"};
    char address[16];
    if (json_keys(j, params, keys, 2) ||
        settings_boolean(j, params, "reserved", &d->reserved) ||
        settings_string(j, params, "ip", address, sizeof(address),
                        d->reserved) < 0)
      goto done;
    if (d->reserved) {
      if (!in_zone(address, d->zone)) {
        const char reason[] = "reservation_outside_zone";
        settings_put(directory, "adapter-failure", reason, sizeof(reason)-1, 0600);
        goto done;
      }
      strcpy(d->ip, address);
      if (!mgmt_boot_restore) {
        int conflict = reservation_conflict(d);
        if (conflict > 0) goto conflict;
        if (conflict < 0) {
          const char reason[] = "reservation_check_failed";
          settings_put(directory, "adapter-failure", reason, sizeof(reason)-1, 0600);
          goto done;
        }
      }
    } else {
      char current[16], zone[6];
      if (!lease_identity(d->mac, current, zone, true) && !strcmp(zone, d->zone))
        strcpy(d->ip, current);
    }
  } else if (!strcmp(component, "device-route") && d) {
    /* A DHCP swap can leave the selected client's new IP on a stale
     * row. Resolve the whole snapshot before validating the route.
     * Compaction may move the selected device, so look it up by MAC. */
    int refreshed = refresh_lease_addresses(model);
    if (refreshed >= 0) {
      d = NULL;
      for (unsigned i = 0; i < model->count; i++)
        if (!strcasecmp(target, model->devices[i].mac))
          d = &model->devices[i];
    }
    if (refreshed < 0 || !d || !*d->ip) {
      const char *reason = refreshed == -1 ? "lease_snapshot_unavailable"
                                           : "device_address_conflict";
      settings_put(directory, "adapter-failure", reason, strlen(reason), 0600);
      goto done;
    }
    const char *const keys[] = {"via", "mode", "failClosed", "exitNode"};
    if (json_keys(j, params, keys,
                  json_get(j, params, "exitNode") >= 0 ? 4 : 3) ||
        parse_route(j, params, d))
      goto done;
    if (!strncmp(d->via, "wg-ui", 5)) {
      char prefixes[1024];
      if (!wg_profile_enabled(d->via)) {
        const char reason[] = "wireguard_profile_disabled";
        (void)settings_put(directory, "adapter-failure", reason, sizeof(reason) - 1, 0600);
        goto done;
      }
      if (wg_allowed_prefixes(d->via, prefixes, sizeof(prefixes)) < 0)
        goto done;
      if (!strcmp(d->mode, "all")) {
        bool default_route = false;
        char *save;
        for (char *prefix = strtok_r(prefixes, ", \t\n", &save); prefix;
             prefix = strtok_r(NULL, ", \t\n", &save))
          if (!strcmp(prefix, "0.0.0.0/0"))
            default_route = true;
        if (!default_route) {
          const char reason[] = "wireguard_default_route_missing";
          (void)settings_put(directory, "adapter-failure", reason, sizeof(reason) - 1, 0600);
          goto done;
        }
      }
    }
    if (!strcmp(d->via, "tailscale") &&
        (!*d->exit_node || strcmp(d->mode, "all") ||
         !tailscale_exit_matches(d->exit_node)))
      goto done;
  } else
    goto done;
  unsigned total = 0;
  for (unsigned i = 0; i < model->count; i++) {
    total += model->devices[i].count;
    for (unsigned k = 0; k < i; k++)
      if (*model->devices[i].ip && !strcmp(model->devices[i].ip, model->devices[k].ip)) {
        if (!strcmp(component, "reserve")) goto conflict;
        goto done;
      }
  }
  if (total > RULES_TOTAL)
    goto done;
  if (restricted_home(model) && home_ipv6_forwarding_active()) {
    const char reason[] = "ipv6_home_policy_conflict";
    (void)settings_put(directory, "adapter-failure", reason, sizeof(reason) - 1, 0600);
    goto done;
  }
  int n = model_json(model, text, POLICY_TEXT + 1);
  if (n < 0 || settings_put(directory, "policy-new", text, (size_t)n, 0600) ||
      settings_snapshot_file(directory, "policy-dns",
                             "/etc/dnsmasq-policy.conf"))
    goto done;
  if (!strcmp(component, "reserve") && d) {
    unsigned zone = !strcmp(d->zone, "home")  ? 0
                    : !strcmp(d->zone, "iot") ? 1
                                              : 2;
    char path[96];
    snprintf(path, sizeof(path),
             zone ? "/etc/udhcpd-%s.conf" : "/etc/udhcpd.conf",
             zone ? d->zone : "");
    if (settings_snapshot_file(directory, "policy-dhcp", path))
      goto done;
    char source[16384], candidate[16384];
    if (settings_read_file(path, source, sizeof(source)) <= 0)
      goto done;
    struct buffer b;
    buffer_init(&b, candidate, sizeof(candidate));
    for (char *line = source; *line;) {
      char *end = strchr(line, '\n');
      size_t length = end ? (size_t)(end - line) : strlen(line);
      char mac[18], ip[16];
      bool skip = false;
      if (end) *end = '\0';
      char keyword[32];
      if (sscanf(line, "%31s", keyword) == 1 && !strcasecmp(keyword, "static_lease")) {
        if (sscanf(line, "%*s %17s %15s", mac, ip) != 2 ||
            !mac_address(mac) || !settings_ipv4(ip)) goto done;
        if (!strcasecmp(mac, d->mac))
          skip = true;
        else if (d->reserved && !strcmp(ip, d->ip))
          goto conflict;
      }
      if (!skip)
        buffer_printf(&b, "%.*s\n", (int)length, line);
      if (!end)
        break;
      line = end + 1;
    }
    if (d->reserved)
      buffer_printf(&b, "static_lease %s %s\n", d->mac, d->ip);
    if (b.failed ||
        settings_put(directory, "policy-new-dhcp", candidate, b.used, 0600) ||
        settings_put(directory, "policy-dhcp-path", path, strlen(path), 0600))
      goto done;
    snprintf(path, sizeof(path), zone ? "udhcpd-%s" : "udhcpd",
             zone ? d->zone : "");
    if (settings_put(directory, "policy-dhcp-service", path, strlen(path),
                     0600))
      goto done;
  }
  result = 0;
  goto done;
conflict:
  settings_put(directory, "adapter-failure", "reservation_conflict",
               sizeof("reservation_conflict") - 1, 0600);
done:
  free(text);
  free(model);
  return result;
}

static int policy_reconcile_wait(unsigned wait_ms, bool reservation);
static int policy_apply(const char *target, const char *directory,
                        bool rollback) {
  (void)target;
  int result = 0;
  if (rollback ? settings_restore_file(directory, "policy-state", POLICY_STATE)
               : settings_install(directory, "policy-new", POLICY_STATE, 0600))
    return -1;
  char path[96], name[64];
  bool reservation = settings_get(directory, "policy-dhcp-path", path, sizeof(path)) > 0;
  if (reservation) {
    if (rollback ? settings_restore_file(directory, "policy-dhcp", path)
                 : settings_install(directory, "policy-new-dhcp", path, 0600))
      result = -1;
    if (settings_get(directory, "policy-dhcp-service", name, sizeof(name)) <=
            0 ||
        restart(name))
      result = -1;
  }
  if (rollback && settings_restore_file(directory, "policy-dns",
                                        "/etc/dnsmasq-policy.conf"))
    result = -1;
  if (policy_reconcile_wait(0, reservation && !rollback))
    result = -1;
  return result;
}

extern bool tailscale_exit_matches(const char *ip);
static bool interface_valid(const char *value) {
  if (!*value || strlen(value) >= IFNAMSIZ)
    return false;
  for (const unsigned char *p = (const unsigned char *)value; *p; p++)
    if (!isalnum(*p) && *p != '-' && *p != '_' && *p != '.')
      return false;
  return true;
}
static int restore_table(bool ipv6, const char *text, size_t size) {
  const char *const argv[] = {ipv6 ? "/sbin/ip6tables-restore"
                                   : "/sbin/iptables-restore",
                              "-w", "3", "--noflush", NULL};
  return command(argv, text, size);
}
static int hook(bool ipv6, const char *table, const char *base,
                const char *chain, bool remove) {
  const char *program = ipv6 ? "/sbin/ip6tables" : "/sbin/iptables";
  const char *const check[] = {program, "-w", "3",  "-t",  table,
                               "-C",    base, "-j", chain, NULL};
  bool exists = !command(check, NULL, 0);
  if (remove) {
    if (!exists)
      return 0;
    const char *const argv[] = {program, "-w", "3",  "-t",  table,
                                "-D",    base, "-j", chain, NULL};
    return command(argv, NULL, 0);
  }
  if (exists)
    return 0;
  const char *position = !strcmp(chain, "UI_MGMT_F") ? "2" : "1";
  const char *const argv[] = {program, "-w", "3", "-t", table, "-I",
                              base, position, "-j", chain, NULL};
  return command(argv, NULL, 0);
}
static int force_guard(bool enabled) {
  static const char guard[] = "*filter\n:UI_MGMT_G - [0:0]\n-F UI_MGMT_G\n-A "
                              "UI_MGMT_G -j DROP\nCOMMIT\n";
  if (enabled && (restore_table(false, guard, sizeof(guard) - 1) ||
                  restore_table(true, guard, sizeof(guard) - 1)))
    return -1;
  return hook(false, "filter", "FORWARD", "UI_MGMT_G", !enabled) ||
                 hook(true, "filter", "FORWARD", "UI_MGMT_G", !enabled)
             ? -1
             : 0;
}
static void endpoint_match(struct buffer *b, const struct device_rule *r,
                           unsigned device, unsigned index, bool inbound,
                           bool reply) {
  if (!strcmp(r->kind, "domain"))
    buffer_printf(b, " -m set --match-set mgd%ur%u %s", device, index,
                  inbound ? "src" : "dst");
  else
    buffer_printf(b, " %s %s", inbound ? "-s" : "-d", r->target);
  if (strcmp(r->protocol, "any"))
    buffer_printf(b, " -p %s", r->protocol);
  if (strcmp(r->port, "*"))
    buffer_printf(b, " %s %s", reply ? "--sport" : "--dport", r->port);
}
static int client_exceptions(struct buffer *filter, const struct policy_model *model) {
  for (unsigned i = 0; i < model->count; ++i) {
    const struct device_policy *src = model->devices + i;
    if (!*src->ip) continue;
    bool denies_written = false;
    for (unsigned j = 0; j < src->count; ++j) {
      const struct device_rule *rule = src->rules + j;
      if (!rule->enabled || strcmp(rule->kind, "client")) continue;
      const struct device_policy *dst = client_target(model, src, rule->target);
      if (!dst) continue;
      char in[IFNAMSIZ], out[IFNAMSIZ];
      if (wireless_zone_bridge(src->zone, in, sizeof(in)) ||
          wireless_zone_bridge(dst->zone, out, sizeof(out))) return -1;
      /* Preserve outbound denials before any opt-in point-to-point grant. */
      if (!denies_written) {
        for (unsigned k = 0; k < src->count; ++k) {
          const struct device_rule *deny = src->rules + k;
          if (!deny->enabled || strcmp(deny->action, "deny") ||
              strcmp(deny->direction, "outbound")) continue;
          buffer_printf(filter, "-A UI_MGMT_F -i %s -s %s -m mac --mac-source %s",
                        in, src->ip, src->mac);
          endpoint_match(filter, deny, i, k, false, false);
          buffer_printf(filter, " -j DROP\n");
        }
        denies_written = true;
      }
      for (unsigned reply = 0; reply < 2; ++reply) {
        buffer_printf(filter, "-A UI_MGMT_F -i %s -o %s -s %s -d %s -m mac --mac-source %s",
                      reply ? out : in, reply ? in : out, reply ? dst->ip : src->ip,
                      reply ? src->ip : dst->ip, reply ? dst->mac : src->mac);
        if (strcmp(rule->protocol, "any")) buffer_printf(filter, " -p %s", rule->protocol);
        if (strcmp(rule->port, "*"))
          buffer_printf(filter, " %s %s", reply ? "--sport" : "--dport", rule->port);
        buffer_printf(filter, " -m conntrack --ctdir %s --ctstate %s -j ACCEPT\n",
                      reply ? "REPLY" : "ORIGINAL", reply ? "ESTABLISHED" : "NEW,ESTABLISHED");
      }
    }
  }
  return filter->failed ? -1 : 0;
}

static bool routes_use_table(const char *routes, unsigned table) {
  for (const char *line = routes; *line;) {
    const char *end = strchr(line, '\n');
    if (!end)
      end = line + strlen(line);
    const char *field = strstr(line, " table ");
    if (field && field < end) {
      char *last;
      unsigned long value = strtoul(field + 7, &last, 10);
      if (last != field + 7 && last <= end && value == table &&
          (last == end || isspace((unsigned char)*last)))
        return true;
    }
    line = *end ? end + 1 : end;
  }
  return false;
}
static int preflight_table(bool ipv6, const char *text, size_t size) {
  const char *const argv[] = {ipv6 ? "/sbin/ip6tables-restore"
                                   : "/sbin/iptables-restore",
                              "-w",
                              "3",
                              "--test",
                              "--noflush",
                              NULL};
  return command(argv, text, size);
}

/* iproute2 processes each complete line in order, stopping on the first
 * failure. Keep the forwarding guard until all batches and hooks succeed.
 * Only canonical CIDRs, fixed interface tokens and numbers reach a line. */
struct route_batch {
  char data[4096];
  size_t used;
};

static int route_flush(struct route_batch *batch) {
  if (!batch->used) return 0;
  const char *const ip[] = {"/usr/sbin/ip-full", "-4", "-batch", "-", NULL};
  if (command(ip, batch->data, batch->used)) return -1;
  batch->used = 0;
  return 0;
}

static int route_line(struct route_batch *batch, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
static int route_line(struct route_batch *batch, const char *fmt, ...) {
  char line[192];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(line, sizeof(line), fmt, ap);
  va_end(ap);
  if (n <= 0 || (size_t)n >= sizeof(line) ||
      strspn(line, " abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-/") != (size_t)n)
    return -1;
  if (batch->used + (size_t)n + 1 >= sizeof(batch->data) && route_flush(batch))
    return -1;
  memcpy(batch->data + batch->used, line, (size_t)n);
  batch->used += (size_t)n;
  batch->data[batch->used++] = '\n';
  batch->data[batch->used] = 0;
  return 0;
}

/* Read the kernel's selected gateway, never a value from the DHCP script. */
static int wan_gateway(const char *wan, char gateway[16]) {
  char route[2048];
  gateway[0] = 0;
  /* PPP may not exist yet. Its ip-up hook will install the device route. */
  if (!strcmp(wan, "ppp0") && !if_nametoindex(wan)) return 0;
  const char *const argv[] = {"/usr/sbin/ip-full", "-4", "route", "show",
                              "table", "main", "default", "dev", wan, NULL};
  if (platform_run(argv, NULL, 0, route, sizeof(route), 2000) < 0) return -1;
  route[strcspn(route, "\n")] = 0;
  if (!*route) return 0;
  char *via = strstr(route, "via ");
  if (via && (sscanf(via, "via %15s", gateway) != 1 || !settings_ipv4(gateway)))
    return -1;
  return 1;
}

/* Snapshot the LAN prefixes once. VLAN priority must precede every VPN
 * policy, even if the tunnel has a more specific route. */
static int policy_routes(const struct policy_model *model, const char *wan,
                         const char *routes) {
  char current[8192], networks[3][32] = {{0}}, gateway[16] = {0};
  int wan_ready = -1;
  struct route_batch batch = {0};
  const char *const show[] = {"/usr/sbin/ip-full", "-4", "rule", "show", NULL};
  if (platform_run(show, NULL, 0, current, sizeof(current), 2000) < 0)
    return -1;
  for (unsigned z = 0; z < 3; z++) {
    char needle[24], lan[16], text[16];
    unsigned prefix;
    snprintf(needle, sizeof(needle), "%u:", 4800 + z);
    for (const char *line = current; *line;) {
      if (!strncmp(line, needle, strlen(needle)) &&
          route_line(&batch, "rule del priority %u", 4800 + z)) return -1;
      const char *end = strchr(line, '\n');
      if (!end) break;
      line = end + 1;
    }
    if (wireless_zone_network(zone_names[z], lan, sizeof(lan), &prefix)) {
      if (!z) return -1;
      continue;
    }
    struct in_addr address;
    if (!prefix || prefix > 30 || inet_pton(AF_INET, lan, &address) != 1)
      return -1;
    address.s_addr = htonl(ntohl(address.s_addr) & (UINT32_MAX << (32 - prefix)));
    if (!inet_ntop(AF_INET, &address, text, sizeof(text))) return -1;
    snprintf(networks[z], sizeof(networks[z]), "%s/%u", text, prefix);
    if (route_line(&batch, "rule add priority %u to %s lookup main",
                   4800 + z, networks[z])) return -1;
  }
  for (unsigned i = 0; i < DEVICES_MAX; i++) {
    unsigned priority = 5000 + i, table = 200 + i;
    char needle[24];
    snprintf(needle, sizeof(needle), "%u:", priority);
    for (const char *line = current; *line;) {
      if (!strncmp(line, needle, strlen(needle)) &&
          route_line(&batch, "rule del priority %u", priority)) return -1;
      const char *end = strchr(line, '\n');
      if (!end) break;
      line = end + 1;
    }
    if (routes_use_table(routes, table) &&
        route_line(&batch, "route flush table %u", table)) return -1;
    if (i >= model->count || !*model->devices[i].ip) continue;
    for (unsigned z = 0; z < 3; z++)
      if (*networks[z] && route_line(&batch,
          "route replace throw %s table %u metric 1", networks[z], table))
        return -1;
    const struct device_policy *device = &model->devices[i];
    bool direct = !strcmp(device->via, "direct");
    bool ts = !strcmp(device->via, "tailscale");
    const char *iface = direct ? wan : ts ? "tailscale0" : device->via;
    if (!interface_valid(iface)) return -1;
    bool available = direct || ((mgmt_test || if_nametoindex(iface)) &&
                                (ts ? tailscale_exit_matches(device->exit_node)
                                    : wg_profile_enabled(iface)));
    if (direct) {
      if (wan_ready < 0) wan_ready = wan_gateway(wan, gateway);
      if (wan_ready < 0) return -1;
      available = wan_ready != 0;
    }
    char prefixes[1024], *save;
    if (direct || !strcmp(device->mode, "all")) strcpy(prefixes, "default");
    else if (wg_allowed_prefixes(iface, prefixes, sizeof(prefixes)) < 0) return -1;
    for (char *prefix = strtok_r(prefixes, ",", &save); prefix;
         prefix = strtok_r(NULL, ",", &save)) {
      while (*prefix == ' ') prefix++;
      size_t n = strlen(prefix);
      while (n && prefix[n-1] == ' ') prefix[--n] = 0;
      if (strchr(prefix, ':')) continue;
      if (strcmp(prefix, "default") && !settings_cidr(prefix, AF_INET)) return -1;
      if (available && route_line(&batch, "route add %s%s%s dev %s table %u metric 10",
           prefix, direct && *gateway ? " via " : "", direct ? gateway : "", iface, table))
        return -1;
      if (((direct && !available) || (!direct && device->fail_closed)) &&
          route_line(&batch, "route add blackhole %s table %u metric 32760",
                     prefix, table)) return -1;
    }
    if (route_line(&batch, "rule add priority %u fwmark 0x%x/0xff00 lookup %u",
                   priority, (0x70 + i) << 8, table)) return -1;
  }
  return route_flush(&batch);
}

static int check_bridge_controls(void) {
#ifdef MGMT_TEST
  if (mgmt_test)
    return 0;
#endif
  const char *const paths[] = {"/proc/sys/net/bridge/bridge-nf-call-iptables",
                               "/proc/sys/net/bridge/bridge-nf-call-ip6tables"};
  for (unsigned i = 0; i < 2; i++) {
    int fd = fixed_open(paths[i], O_WRONLY, 0);
    if (fd < 0)
      return -1;
    close_fd(&fd);
  }
  return 0;
}

/* One snapshot and at most one no-flush transaction per family. Never
 * replay text from iptables-save. Only emit the fixed jumps below. */
static int policy_hooks(bool ipv6, bool nat, char *snapshot, size_t capacity) {
  static const struct {
    const char *table, *base, *target;
  } hooks[] = {
    {"filter", "INPUT", "UI_MGMT_I"},
    {"filter", "FORWARD", "UI_MGMT_F"},
    {"nat", "PREROUTING", "UI_MGMT_N"},
    {"nat", "POSTROUTING", "UI_MGMT_S"},
    {"mangle", "PREROUTING", "UI_MGMT_M"},
  };
  const char *const save[] = {ipv6 ? "/sbin/ip6tables-save" : "/sbin/iptables-save", NULL};
  enum { COUNT = sizeof(hooks) / sizeof(hooks[0]) };
  bool installed[COUNT] = {0};
  if (platform_run(save, NULL, 0, snapshot, capacity, 3000) < 0) {
    /* Large administrator rulesets may exceed the snapshot budget. */
    for (unsigned i = 0; i < COUNT; ++i) {
      if (!strcmp(hooks[i].table, "nat") && (!nat || (ipv6 && !strcmp(hooks[i].target, "UI_MGMT_N")))) continue;
      if (hook(ipv6, hooks[i].table, hooks[i].base, hooks[i].target, false))
        return -1;
    }
    return 0;
  }
  char *state;
  const char *table = NULL;
  bool guarded = false;
  for (char *line = strtok_r(snapshot, "\n", &state); line;
       line = strtok_r(NULL, "\n", &state)) {
    if (*line == '*') { table = line + 1; continue; }
    if (!strcmp(line, "COMMIT")) { table = NULL; continue; }
    if (!table || strncmp(line, "-A ", 3)) continue;
    if (!strcmp(table, "filter") && !strncmp(line, "-A FORWARD ", 11) && !guarded) {
      if (strcmp(line, "-A FORWARD -j UI_MGMT_G")) return -1;
      guarded = true;
    }
    for (unsigned i = 0; i < COUNT; ++i) {
      if (installed[i] || strcmp(table, hooks[i].table)) continue;
      char expected[64];
      snprintf(expected, sizeof(expected), "-A %s -j %s", hooks[i].base, hooks[i].target);
      if (!strcmp(line, expected)) installed[i] = true;
    }
  }
  if (!guarded) return -1;
  struct buffer b;
  char payload[512];
  buffer_init(&b, payload, sizeof(payload));
  table = NULL;
  for (unsigned i = 0; i < COUNT; ++i) {
    if (installed[i]) continue;
    if (!strcmp(hooks[i].table, "nat") && (!nat || (ipv6 && !strcmp(hooks[i].target, "UI_MGMT_N")))) continue;
    if (!table || strcmp(table, hooks[i].table)) {
      if (table) buffer_printf(&b, "COMMIT\n");
      buffer_printf(&b, "*%s\n", hooks[i].table);
      table = hooks[i].table;
    }
    /* Keep the DROP jump first until DNS and SSH policy have succeeded. */
    buffer_printf(&b, "-I %s %u -j %s\n", hooks[i].base,
                  !strcmp(hooks[i].base, "FORWARD") ? 2u : 1u, hooks[i].target);
  }
  if (!table) return 0;
  buffer_printf(&b, "COMMIT\n");
  return b.failed ? -1 : restore_table(ipv6, b.s, b.used);
}

static void policy_timing(uint64_t *start, const char *name) {
  if (!*start) return;
  uint64_t now = boottime_ms();
  safe_log("boot", name, 200, now - *start);
  *start = now;
}

/* dnsmasq is already started by boot-local-services. Reuse an exact,
 * root-owned policy on boot or a reservation edit without flushed sets.
 * Rollback must reload even when it has already restored the original file.
 */
static bool dns_policy_matches(const char *data, size_t len, char *scratch, size_t cap) {
  int fd = fixed_open("/etc/dnsmasq-policy.conf", O_RDONLY | O_NONBLOCK, 0);
  struct stat st;
  if (fd < 0) return false;
  bool matches = len < cap && !fstat(fd, &st) && S_ISREG(st.st_mode) &&
                 st.st_nlink == 1 && (st.st_mode & 07777) == 0600 &&
                 st.st_uid == (mgmt_test ? geteuid() : 0) &&
                 st.st_size == (off_t)len &&
                 read(fd, scratch, len + 1) == (ssize_t)len &&
                 !memcmp(data, scratch, len);
  close_fd(&fd);
  return matches;
}

static int reconcile_locked(const struct policy_model *model, bool boot, bool reservation) {
  uint64_t started = boot ? boottime_ms() : 0;
  char wan[IFNAMSIZ];
  if (read_small("/run/wan_iface", wan, sizeof(wan)) <= 0)
    return -1;
  wan[strcspn(wan, "\r\n")] = 0;
  if (!interface_valid(wan) || !strcmp(wan, "br0") || !strcmp(wan, "br-iot") ||
      !strcmp(wan, "br-guest"))
    return -1;
  const char *const sysctl[] = {"/sbin/sysctl", "-w",
                                "net.bridge.bridge-nf-call-iptables=1",
                                "net.bridge.bridge-nf-call-ip6tables=1", NULL};
  char *filter = malloc(4096), *nat = malloc(4096),
       *mangle = malloc(4096), *v6 = malloc(4096),
       *sets = calloc(1, 8192), *dns = calloc(1, 8192);
  if (!filter || !nat || !mangle || !v6 || !sets || !dns) {
    free(filter);
    free(nat);
    free(mangle);
    free(v6);
    free(sets);
    free(dns);
    return -1;
  }
  int result = -1;
  const char *stage = "compile";
  char mangle6[2048], nat6[2048], set_flushes[4096], ipv6_tables[512];
  bool nat6_available =
      read_small("/proc/net/ip6_tables_names", ipv6_tables,
                 sizeof(ipv6_tables)) > 0 &&
      (strstr(ipv6_tables, "nat\n") || !strcmp(ipv6_tables, "nat"));
  int exit_server = tailscale_advertises_exit();
  if (exit_server < 0) {
    fprintf(stderr, "policy: tailscale-preferences failed (errno %d)\n", errno);
    free(filter);
    free(nat);
    free(mangle);
    free(v6);
    free(sets);
    free(dns);
    return -1;
  }
  struct buffer f, n, m, s, x, d, m6, n6, sf;
  buffer_init(&f, filter, 4096);
  f.growth_limit = POLICY_TEXT;
  buffer_init(&n, nat, 4096);
  n.growth_limit = POLICY_TEXT;
  buffer_init(&m, mangle, 4096);
  m.growth_limit = POLICY_TEXT;
  buffer_init(&m6, mangle6, sizeof(mangle6));
  buffer_init(&n6, nat6, sizeof(nat6));
  buffer_init(&x, v6, 4096);
  x.growth_limit = POLICY_TEXT;
  buffer_init(&s, sets, 8192);
  buffer_init(&d, dns, 8192);
  buffer_init(&sf, set_flushes, sizeof(set_flushes));
  buffer_printf(
      &f,
      "*filter\n:UI_MGMT_F - [0:0]\n:UI_MGMT_I - [0:0]\n:UI_SSH_IN - [0:0]\n-F "
      "UI_MGMT_F\n-F UI_MGMT_I\n"
      "-A UI_MGMT_I -p tcp --dport 22 -j RETURN\n"
      "-A UI_MGMT_I -p tcp --dport 2230:2233 -j UI_SSH_IN\n");
  buffer_printf(&f,
                "-A UI_MGMT_F -i br0 -m connmark --mark 0x01000000/0x01000000 "
                "! -o tailscale0 -j DROP\n");
  buffer_printf(&n, "*nat\n:UI_MGMT_N - [0:0]\n:UI_MGMT_S - [0:0]\n-F "
                    "UI_MGMT_N\n-F UI_MGMT_S\n");
  buffer_printf(&m, "*mangle\n:UI_MGMT_M - [0:0]\n-F UI_MGMT_M\n");
  buffer_printf(&m6, "*mangle\n:UI_MGMT_M - [0:0]\n-F UI_MGMT_M\n");
  buffer_printf(&n6, "*nat\n:UI_MGMT_S - [0:0]\n-F UI_MGMT_S\n");
  if (exit_server) {
    buffer_printf(&m, "-A UI_MGMT_M -i tailscale0 -j CONNMARK --set-xmark "
                      "0x02000000/0x02000000\n"
                      "-A UI_MGMT_M -i tailscale0 -j MARK --set-xmark "
                      "0x00080000/0x00ff0000\n");
    buffer_printf(&m6, "-A UI_MGMT_M -i tailscale0 -j CONNMARK --set-xmark "
                       "0x02000000/0x02000000\n"
                       "-A UI_MGMT_M -i tailscale0 -j MARK --set-xmark "
                       "0x00080000/0x00ff0000\n");
  }
  /* Pinned Tailscale tsconst/linuxfw.go reserves bits 16..23. Its bypass
   * rules run at 5210..5250, after this adapter's device rules at 5000..5015.
   * Forwarded clients keep their explicitly selected uplink while router-
   * originated traffic can use the router's chosen Tailscale exit node. */
  /* Replies to an authenticated incoming subnet connection must reach the
   * Tailscale route table before the LAN bypass or per-device policy rules.
   * Preserve unrelated mark bits, including the hardware-flow-cache marks. */
  buffer_printf(&m,
                "-A UI_MGMT_M -i br0 -m connmark --mark 0x01000000/0x01000000 "
                "-j MARK --set-xmark 0x00000000/0x00ffff00\n"
                "-A UI_MGMT_M -i br0 -m connmark --mark 0x01000000/0x01000000 "
                "-j RETURN\n");
  for (unsigned zone = 0; zone < 3; zone++) {
    const char *bridge = zone == 0 ? "br0" : zone == 1 ? "br-iot" : "br-guest";
    buffer_printf(
        &m, "-A UI_MGMT_M -i %s -j MARK --set-xmark 0x00080000/0x00ff0000\n",
        bridge);
    buffer_printf(
        &m6, "-A UI_MGMT_M -i %s -j MARK --set-xmark 0x00080000/0x00ff0000\n",
        bridge);
  }
  for (unsigned zone = 0; zone < 3; zone++) {
    char gateway[16];
    unsigned prefix;
    if (!wireless_zone_network(zone_names[zone], gateway, sizeof(gateway), &prefix))
      buffer_printf(&m,
                    "-A UI_MGMT_M -i br+ -d %s/%u -j MARK --set-xmark 0x0/0xff00\n"
                    "-A UI_MGMT_M -i br+ -d %s/%u -j RETURN\n",
                    gateway, prefix, gateway, prefix);
  }
  buffer_printf(&m6, "-A UI_MGMT_M -j RETURN\nCOMMIT\n");
  buffer_printf(&x, "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT "
                    "ACCEPT [0:0]\n:UI_MGMT_F - [0:0]\n:UI_MGMT_I - [0:0]\n-F "
                    "UI_MGMT_F\n-F UI_MGMT_I\n"
                    "-A UI_MGMT_I -p tcp --dport 22 -j RETURN\n"
                    "-A UI_MGMT_I -p tcp --dport 2230:2233 -j DROP\n");
  buffer_printf(&d, "# Managed DNS-backed address sets; bounded cache and set "
                    "lifetimes.\nmax-ttl=300\nmax-cache-ttl=300\n");
  bool force[3] = {false, true, true};
  char dns_state[1024];
  struct json json;
  if (settings_read_file(RUNTIME "/mgmtd/network-dns.json", dns_state,
                         sizeof(dns_state)) > 0 &&
      !json_parse(&json, dns_state, strlen(dns_state))) {
    if (settings_boolean(&json, 0, "forceIoTDns", &force[1]) ||
        settings_boolean(&json, 0, "forceGuestDns", &force[2]))
      goto done;
  }
  if (web_policy_read().tailnet) {
    buffer_printf(&f,"-A UI_MGMT_I -i tailscale0 -s 100.64.0.0/10 -p tcp --dport %u -j ACCEPT\n",MGMT_HTTPS_PORT);
    buffer_printf(&x,"-A UI_MGMT_I -i tailscale0 -s fd7a:115c:a1e0::/48 -p tcp --dport %u -j ACCEPT\n",MGMT_HTTPS_PORT);
  }
  struct ike_profile ike={0};
  if (ike_load(&ike)) goto done;
  explicit_bzero(ike.secret,sizeof(ike.secret));
  if (ike.enabled) {
    /* No address in this site may leave over a plaintext or fallback route. */
    buffer_printf(&f,
      "-A UI_MGMT_F -d %s ! -o ipsec0 -j DROP\n"
      "-A UI_MGMT_F -s %s ! -i ipsec0 -j DROP\n"
      "-A UI_MGMT_I -i ipsec0 -j DROP\n"
      "-A UI_MGMT_I -i %s -s %s -p udp --dport 500 -j ACCEPT\n"
      "-A UI_MGMT_I -i %s -s %s -p udp --dport 4500 -j ACCEPT\n"
      "-A UI_MGMT_I -i %s -s %s -p esp -j ACCEPT\n",
      ike.remote,ike.remote,wan,ike.peer,wan,ike.peer,wan,ike.peer);
    buffer_printf(&n,"-A UI_MGMT_S -o ipsec0 -j ACCEPT\n");
    buffer_printf(&m,"-A UI_MGMT_M -i br0 -d %s -j RETURN\n",ike.remote);
  }
  if (client_exceptions(&f, model)) goto done;
  for (unsigned i = 0; i < 3; i++)
    for (unsigned k = 0; k < 3; k++)
      if (i != k)
        buffer_printf(&f, "-A UI_MGMT_F -i %s -o %s -j DROP\n",
                      i ? i == 1 ? "br-iot" : "br-guest" : "br0",
                      k ? k == 1 ? "br-iot" : "br-guest" : "br0");
  for (unsigned zone = 1; zone < 3; zone++) {
    const char *bridge = zone == 1 ? "br-iot" : "br-guest";
    buffer_printf(&f,
                  "-A UI_MGMT_I -i %s -p udp --dport 67:68 -j ACCEPT\n-A "
                  "UI_MGMT_I -i %s -p udp --dport 53 -j ACCEPT\n-A UI_MGMT_I "
                  "-i %s -p tcp --dport 53 -j ACCEPT\n",
                  bridge, bridge, bridge);
    buffer_printf(&x,
                  "-A UI_MGMT_I -i %s -j DROP\n-A UI_MGMT_F -i %s -j DROP\n-A "
                  "UI_MGMT_F -o %s -j DROP\n",
                  bridge, bridge, bridge);
    if (force[zone])
      buffer_printf(
          &n,
          "-A UI_MGMT_N -i %s -p udp --dport 53 -j REDIRECT --to-ports 53\n-A "
          "UI_MGMT_N -i %s -p tcp --dport 53 -j REDIRECT --to-ports 53\n",
          bridge, bridge);
  }
  for (unsigned i = 0; i < model->count; i++) {
    const struct device_policy *device = &model->devices[i];
    char bridge[IFNAMSIZ];
    if (wireless_zone_bridge(device->zone, bridge, sizeof(bridge)))
      goto done;
    bool restricted =
        device->blocked || device->count || strcmp(device->via, "direct");
    if (restricted) {
      buffer_printf(&x, "-A UI_MGMT_F -i %s -m mac --mac-source %s -j DROP\n",
                    bridge, device->mac);
      if (!strcmp(device->zone, "home"))
        buffer_printf(&x, "-A UI_MGMT_F -o br0 -j DROP\n");
    }
    /* A prior lease moved. Keep this MAC isolated until it gets a new
     * verified address, without matching traffic for the new owner. */
    if (!*device->ip) {
      buffer_printf(&f, "-A UI_MGMT_F -m mac --mac-source %s -j DROP\n", device->mac);
      if (device->blocked)
        buffer_printf(&f, "-A UI_MGMT_I -m mac --mac-source %s -j DROP\n", device->mac);
      continue;
    }
    if (device->blocked) {
      buffer_printf(
          &f,
          "-A UI_MGMT_F -m mac --mac-source %s -j DROP\n-A UI_MGMT_F -d %s -j "
          "DROP\n-A UI_MGMT_I -m mac --mac-source %s -j DROP\n",
          device->mac, device->ip, device->mac);
      buffer_printf(&x, "-A UI_MGMT_I -m mac --mac-source %s -j DROP\n",
                    device->mac);
      continue;
    }
    buffer_printf(&m,
                  "-A UI_MGMT_M -i %s -s %s -m mac --mac-source %s -j MARK "
                  "--set-xmark 0x%x/0xff00\n",
                  bridge, device->ip, device->mac, (0x70 + i) << 8);
    for (unsigned r = 0; r < device->count; r++)
      if (device->rules[r].enabled &&
          !strcmp(device->rules[r].kind, "domain")) {
        const char *domain = device->rules[r].target;
        if (!strncmp(domain, "*.", 2))
          domain += 2;
        buffer_printf(&s,
                      "create mgd%ur%u hash:ip family inet timeout 300 maxelem "
                      "256\n",
                      i, r);
        buffer_printf(&sf, "flush mgd%ur%u\n", i, r);
        buffer_printf(&d, "ipset=/%s/mgd%ur%u\n", domain, i, r);
        buffer_printf(
            &n,
            "-A UI_MGMT_N -i %s -m mac --mac-source %s -p udp --dport 53 -j "
            "REDIRECT --to-ports 53\n-A UI_MGMT_N -i %s -m mac --mac-source %s "
            "-p tcp --dport 53 -j REDIRECT --to-ports 53\n",
            bridge, device->mac, bridge, device->mac);
      }
    /* Denies precede allows, independently of browser row ordering. */
    for (unsigned pass = 0; pass < 2; pass++)
      for (unsigned r = 0; r < device->count; r++) {
        const struct device_rule *rule = &device->rules[r];
        if (!rule->enabled || !strcmp(rule->kind,"client") || (!strcmp(rule->action, "deny") ? 0u : 1u) != pass)
          continue;
        bool inbound = !strcmp(rule->direction, "inbound");
        buffer_printf(&f, "-A UI_MGMT_F %s %s", inbound ? "-d" : "-s",
                      device->ip);
        if (!inbound)
          buffer_printf(&f, " -i %s -m mac --mac-source %s", bridge,
                        device->mac);
        else
          buffer_printf(&f, " -i %s", wan);
        endpoint_match(&f, rule, i, r, inbound, false);
        buffer_printf(&f, " -j %s\n", pass ? "ACCEPT" : "DROP");
        if (!inbound) {
          buffer_printf(&f,
                        "-A UI_MGMT_F -o %s -d %s -m conntrack --ctstate "
                        "ESTABLISHED,RELATED",
                        bridge, device->ip);
          endpoint_match(&f, rule, i, r, true, true);
          buffer_printf(&f, " -j %s\n", pass ? "ACCEPT" : "DROP");
        }
      }
    /* A DHCP preference is not an access policy. During renewal an
     * unrestricted Home host may still use its previous LAN address on
     * WAN. Never grant traffic here; normal forwarding rules still apply. */
    if (!restricted && !strcmp(device->zone, "home")) {
      char gateway[16];
      unsigned prefix;
      if (wireless_zone_network("home", gateway, sizeof(gateway), &prefix))
        goto done;
      buffer_printf(&f,
          "-A UI_MGMT_F -i br0 -m mac --mac-source %s ! -s %s/%u -j DROP\n"
          "-A UI_MGMT_F -i br0 -m mac --mac-source %s -s %s -j DROP\n"
          "-A UI_MGMT_F -i br0 -m mac --mac-source %s ! -s %s ! -o %s -j DROP\n",
          device->mac, gateway, prefix, device->mac, gateway,
          device->mac, device->ip, wan);
    } else {
      buffer_printf(&f,
          "-A UI_MGMT_F -i %s -m mac --mac-source %s ! -s %s -j DROP\n",
          bridge, device->mac, device->ip);
    }
    if (!strcmp(device->zone, "home"))
      buffer_printf(&f,
                    "-A UI_MGMT_F -i br0 -s %s -o tailscale0 -m connmark "
                    "--mark 0x01000000/0x01000000 -m conntrack "
                    "--ctstate ESTABLISHED,RELATED -j ACCEPT\n",
                    device->ip);
    if (strcmp(device->via, "direct")) {
      const char *iface =
          !strcmp(device->via, "tailscale") ? "tailscale0" : device->via;
      if (device->fail_closed && !strcmp(device->mode, "all"))
        buffer_printf(&f, "-A UI_MGMT_F -i %s -s %s -m mark --mark 0x%x/0xff00 "
                          "! -o %s -j DROP\n", bridge, device->ip,
                      (0x70 + i) << 8, iface);
      buffer_printf(&n, "-A UI_MGMT_S -s %s -o %s -j MASQUERADE\n", device->ip,
                    iface);
      if (strcmp(device->zone, "iot"))
        buffer_printf(
            &f,
            "-A UI_MGMT_F -s %s -o %s -j ACCEPT\n-A UI_MGMT_F -i %s -d %s -m "
            "conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n",
            device->ip, iface, iface, device->ip);
    }
  }
  if (ike.enabled) {
    char gateway[16];
    unsigned prefix;
    if (wireless_zone_network("home",gateway,sizeof(gateway),&prefix)) goto done;
    buffer_printf(&f,
      "-A UI_MGMT_F -i br0 -o ipsec0 -s %s/%u -d %s -j ACCEPT\n"
      "-A UI_MGMT_F -i ipsec0 -o br0 -s %s -d %s/%u%s -j ACCEPT\n"
      "-A UI_MGMT_F -i ipsec0 -j DROP\n-A UI_MGMT_F -o ipsec0 -j DROP\n",
      gateway,prefix,ike.remote,ike.remote,gateway,prefix,
      ike.inbound?"":" -m conntrack --ctstate ESTABLISHED,RELATED");
  }
  for (unsigned i = 0; i < model->forward_count; i++)
    if (model->forwards[i].enabled) {
      const struct port_forward *value = &model->forwards[i];
      buffer_printf(&n,
                    "-A UI_MGMT_N -i %s -p %s --dport %u -j DNAT "
                    "--to-destination %s:%u\n",
                    wan, value->protocol, value->external, value->ip,
                    value->internal);
      buffer_printf(&f,
                    "-A UI_MGMT_F -i %s -o br0 -d %s -p %s --dport %u -m "
                    "conntrack --ctstate DNAT -j ACCEPT\n",
                    wan, value->ip, value->protocol, value->internal);
    }
  buffer_printf(&f, "-A UI_MGMT_F -i %s -m conntrack --ctstate DNAT -j DROP\n",
                wan);
  for (unsigned zone = 1; zone < 3; zone++) {
    const char *bridge = zone == 1 ? "br-iot" : "br-guest";
    if (zone == 2)
      buffer_printf(&f, "-A UI_MGMT_F -i %s -o %s -j ACCEPT\n", bridge, wan);
    if (zone == 2)
      buffer_printf(&f,
                    "-A UI_MGMT_F -i %s -o %s -m conntrack --ctstate "
                    "ESTABLISHED,RELATED -j ACCEPT\n",
                    wan, bridge);
    buffer_printf(&f,
                  "-A UI_MGMT_F -i %s -j DROP\n-A UI_MGMT_F -o %s -j DROP\n-A "
                  "UI_MGMT_I -i %s -j DROP\n",
                  bridge, bridge, bridge);
    buffer_printf(&n, "-A UI_MGMT_S -o %s -j MASQUERADE\n", wan);
  }
  if (wg_profile_enabled("wg0")) {
    char addresses[256];
    if (wg_profile_address("wg0", addresses, sizeof(addresses)) < 0)
      goto done;
    char *save;
    for (char *address = strtok_r(addresses, ",", &save); address;
         address = strtok_r(NULL, ",", &save)) {
      while (*address == ' ')
        address++;
      if (strchr(address, ':'))
        continue;
      if (!settings_cidr(address, AF_INET))
        goto done;
      buffer_printf(
          &f,
          "-A UI_MGMT_F -i wg0 -s %s -o br0 -j ACCEPT\n-A UI_MGMT_F -i wg0 -s "
          "%s -o %s -j ACCEPT\n-A UI_MGMT_F -i br0 -o wg0 -d %s -m conntrack "
          "--ctstate ESTABLISHED,RELATED -j ACCEPT\n-A UI_MGMT_F -i %s -o wg0 "
          "-d %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n",
          address, address, wan, address, wan, address);
    }
    buffer_printf(&f,
                  "-A UI_MGMT_F -i wg0 -j DROP\n-A UI_MGMT_F -o wg0 -j DROP\n");
  }
  buffer_printf(
      &x,
      "-A UI_MGMT_I -i lo -j ACCEPT\n-A UI_MGMT_I -i br0 -j ACCEPT\n-A "
      "UI_MGMT_I -i %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n",
      wan);
  for (unsigned type = 1; type <= 4; type++)
    buffer_printf(
        &x, "-A UI_MGMT_I -i %s -p ipv6-icmp --icmpv6-type %u -j ACCEPT\n", wan,
        type);
  for (unsigned type = 133; type <= 136; type++)
    buffer_printf(
        &x, "-A UI_MGMT_I -i %s -p ipv6-icmp --icmpv6-type %u -j ACCEPT\n", wan,
        type);
  buffer_printf(
      &x,
      "-A UI_MGMT_I -i %s -p udp --sport 547 --dport 546 -j ACCEPT\n-A "
      "UI_MGMT_F -i br0 -o %s -j ACCEPT\n-A UI_MGMT_F -i %s -o br0 -m "
      "conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n",
      wan, wan, wan);
  if (exit_server) {
    char peer4[INET_ADDRSTRLEN], peer6[INET6_ADDRSTRLEN];
    int port4 = tailscale_peerapi_endpoint(AF_INET, peer4, sizeof(peer4));
    int port6 = tailscale_peerapi_endpoint(AF_INET6, peer6, sizeof(peer6));
    /* Offline boot has no PeerAPI listener yet (NoState / null URLs).
     * DNS ingress is optional until that listener exists. Confirmed exit
     * forwarding policy must still compile so the boot-ready barrier can
     * release the daemon. LocalAPI/parser failures remain fail closed.
     */
    stage = "tailscale-peerapi";
    if (port4 < 0 || port6 < 0)
      goto done;
    if (port4)
      buffer_printf(
          &f, "-A UI_MGMT_I -i tailscale0 -d %s -p tcp --dport %d -j ACCEPT\n",
          peer4, port4);
    if (port6)
      buffer_printf(
          &x, "-A UI_MGMT_I -i tailscale0 -d %s -p tcp --dport %d -j ACCEPT\n",
          peer6, port6);

    buffer_printf(&f,
                  "-A UI_MGMT_F -i tailscale0 -o %s -j ACCEPT\n"
                  "-A UI_MGMT_F -i %s -o tailscale0 -m connmark --mark "
                  "0x02000000/0x02000000 "
                  "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n",
                  wan, wan);
    buffer_printf(&n,
                  "-A UI_MGMT_S -o %s -m connmark --mark 0x02000000/0x02000000 "
                  "-j MASQUERADE\n",
                  wan);
    if (nat6_available) {
      buffer_printf(&x,
                    "-A UI_MGMT_F -i tailscale0 -o %s -j ACCEPT\n"
                    "-A UI_MGMT_F -i %s -o tailscale0 -m connmark --mark "
                    "0x02000000/0x02000000 "
                    "-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n",
                    wan, wan);
      buffer_printf(&n6,
                    "-A UI_MGMT_S -o %s -m connmark --mark "
                    "0x02000000/0x02000000 -j MASQUERADE\n",
                    wan);
    } else {
      /* Older running kernels lack IPv6 NAT. Keep unsupported exit traffic
       * closed until booting a kernel with the required provider. */
      buffer_printf(&x, "-A UI_MGMT_F -i tailscale0 -j DROP\n");
    }
  }
  stage = "tailscale-home-route";
  char tailscale_subnet[64];
  int home_route =
      tailscale_home_route(tailscale_subnet, sizeof(tailscale_subnet));
  if (home_route < 0)
    goto done;
  if (home_route > 0) {
    if (!settings_cidr(tailscale_subnet, AF_INET))
      goto done;
    buffer_printf(&f,
                  "-A UI_MGMT_F -i tailscale0 -o br0 -d %s -j ACCEPT\n-A "
                  "UI_MGMT_F -i br0 -o tailscale0 -s %s -m conntrack --ctstate "
                  "ESTABLISHED,RELATED -j ACCEPT\n",
                  tailscale_subnet, tailscale_subnet);
    buffer_printf(&m,
                  "-A UI_MGMT_M -i tailscale0 -d %s -j CONNMARK --set-xmark "
                  "0x01000000/0x01000000\n",
                  tailscale_subnet);
    buffer_printf(&n,
                  "-A UI_MGMT_S -o br0 -d %s -m connmark --mark "
                  "0x01000000/0x01000000 -j MASQUERADE\n",
                  tailscale_subnet);
  }
  buffer_printf(&f, "-A UI_MGMT_F -i br0 -o br0 -j ACCEPT\n-A UI_MGMT_F -j "
                    "RETURN\n-A UI_MGMT_I -j RETURN\nCOMMIT\n");
  buffer_printf(&x, "-A UI_MGMT_F -j RETURN\n-A UI_MGMT_I -j RETURN\nCOMMIT\n");
  buffer_printf(&n, "-A UI_MGMT_N -j RETURN\n-A UI_MGMT_S -j RETURN\nCOMMIT\n");
  buffer_printf(&m, "-A UI_MGMT_M -j RETURN\nCOMMIT\n");
  buffer_printf(&n6, "-A UI_MGMT_S -j RETURN\nCOMMIT\n");
  if (f.failed || n.failed || m.failed || x.failed || s.failed || d.failed ||
      m6.failed || n6.failed || sf.failed)
    goto done;
  const char *const ipset[] = {"/usr/sbin/ipset", "restore", "-exist", NULL};
  /* Creating an absent set cannot affect existing rules. Preserve active set
   * contents until the guard is installed, including on preflight failure. */
  policy_timing(&started, "policy-compile");
  stage = "set-create";
  if (s.used && command(ipset, sets, s.used))
    goto done;
  /* Reject unsupported rule syntax/extensions before a forwarding DROP. */
  stage = "table-preflight";
  /* Each complete table retains its own COMMIT. Validate and load the
   * same bounded streams under the existing transaction lock. */
  f.growth_limit = 3 * POLICY_TEXT;
  x.growth_limit = POLICY_TEXT + sizeof(mangle6) + sizeof(nat6);
  buffer_printf(&f, "%s%s", n.s, m.s);
  buffer_printf(&x, "%s%s", mangle6, nat6_available ? nat6 : "");
  if (f.failed || x.failed || preflight_table(false, f.s, f.used) ||
      preflight_table(true, x.s, x.used))
    goto done;
  char existing_routes[POLICY_TEXT];
  const char *const route_check[] = {
      "/usr/sbin/ip-full", "-N", "-4", "route", "show", "table", "all", NULL};
  stage = "route-preflight";
  if (platform_run(route_check, NULL, 0, existing_routes,
                   sizeof(existing_routes), 2000) < 0)
    goto done;
  stage = "bridge-preflight";
  if (check_bridge_controls())
    goto done;
  policy_timing(&started, "policy-preflight");
  stage = "forwarding-guard";
  if (force_guard(true) || command(sysctl, NULL, 0))
    goto done;
  stage = "set-flush";
  if (sf.used && command(ipset, set_flushes, sf.used))
    goto done;
  stage = "table-restore";
  if (restore_table(false, f.s, f.used) || restore_table(true, x.s, x.used))
    goto done;
  policy_timing(&started, "policy-guard-tables");
  stage = "routes";
  if (policy_routes(model, wan, existing_routes)) goto done;
  policy_timing(&started, "policy-routes");
  stage = "table-hooks";
  if (policy_hooks(false, true, existing_routes, sizeof(existing_routes)) ||
      policy_hooks(true, nat6_available, existing_routes, sizeof(existing_routes)))
    goto done;
  policy_timing(&started, "policy-hooks");
  stage = "dns-ssh-finalize";
  if ((!boot && !reservation) || s.used || sf.used ||
      !dns_policy_matches(d.s, d.used, existing_routes, sizeof(existing_routes))) {
    if (platform_write("/etc/dnsmasq-policy.conf", d.s, d.used, 0600) ||
        restart("dnsmasq")) goto done;
  }
  if (administration_firewall() || force_guard(false)) goto done;
  policy_timing(&started, "policy-dns-ssh");
  result = 0;
done:
  if (result) {
    int saved_errno = errno;
    safe_log("policy", stage, 500, 0);
    fprintf(stderr, "policy: %s failed (errno %d)\n", stage, saved_errno);
    errno = saved_errno;
  }
  free(f.s);
  free(n.s);
  free(m.s);
  free(x.s);
  free(sets);
  free(dns);
  return result;
}
int policy_interface_used(const char *interface) {
  struct policy_model *model = calloc(1, sizeof(*model));
  if (!model)
    return -1;
  int used = -1;
  if (!load_model(model)) {
    used = 0;
    for (unsigned i = 0; i < model->count; i++)
      if (!strcmp(model->devices[i].via, interface)) {
        used = 1;
        break;
      }
  }
  free(model);
  return used;
}

/* Startup may overlap the independent LAN SSH firewall transaction. Only the
 * boot and dedicated lease workers wait; API callers remain nonblocking.
 */
static int policy_lock(int fd, unsigned wait_ms) {
  if (!flock(fd, LOCK_EX | LOCK_NB)) return 0;
  if (!wait_ms || (errno != EWOULDBLOCK && errno != EAGAIN)) return -1;

  /* flock locks the shared open file description. In the contended boot
   * case only, let the kernel wake a blocking waiter. The parent keeps
   * ownership after reaping it and enforces one absolute deadline. */
  int channel[2];
  if (pipe2(channel, O_CLOEXEC)) return -1;
  pid_t parent = getpid(), waiter = fork();
  if (waiter == 0) {
    close(channel[0]);
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent) _exit(1);
    int rc;
    do { rc = flock(fd, LOCK_EX); } while (rc && errno == EINTR);
    int error = rc ? errno : 0;
    _exit(write(channel[1], &error, sizeof(error)) == sizeof(error) ? 0 : 1);
  }
  close(channel[1]);
  if (waiter < 0) { close(channel[0]); return -1; }
  struct pollfd event = {.fd = channel[0], .events = POLLIN};
  uint64_t deadline = boottime_ms() + wait_ms;
  int error = ETIMEDOUT;
  for (;;) {
    uint64_t now = boottime_ms();
    if (now >= deadline) break;
    int rc = poll(&event, 1, (int)(deadline - now));
    if (rc < 0 && errno == EINTR) continue;
    if (rc < 0) error = errno;
    if (rc > 0 && read(channel[0], &error, sizeof(error)) != sizeof(error))
      error = EIO;
    break;
  }
  close(channel[0]);
  if (error) kill(waiter, SIGKILL);
  int status;
  pid_t done;
  do { done = waitpid(waiter, &status, 0); } while (done < 0 && errno == EINTR);
  if (error || done != waiter || !WIFEXITED(status) || WEXITSTATUS(status)) {
    /* A waiter can acquire concurrently with its timeout. */
    (void)flock(fd, LOCK_UN);
    errno = error ? error : EIO;
    return -1;
  }
  return 0;
}
/* A DHCP lease can arrive after policy replay or change at renewal.
 * Serialize with replay and repair only already-installed direct tables.
 * Leave tunnel routes, LAN throws, marks, DNS and acceleration untouched.
 */
int policy_wan_bound(const char *interface) {
  char wan[IFNAMSIZ], gateway[16], current[8192];
  const char *const show[] = {"/usr/sbin/ip-full", "-4", "rule", "show", NULL};
  struct route_batch batch = {0};
  struct policy_model *model = NULL;
  struct stat st;
  int result = -1;
  if (!interface_valid(interface)) return -1;
  int lock = fixed_open("/run/phoebus-firewall.lock", O_CREAT | O_RDWR, 0600);
  if (lock < 0 || fstat(lock, &st) || !S_ISREG(st.st_mode) ||
      st.st_uid != (mgmt_test ? geteuid() : 0) || (st.st_mode & 0022) ||
      policy_lock(lock, 20000)) goto out;
  if (read_small("/run/wan_iface", wan, sizeof(wan)) <= 0) goto out;
  wan[strcspn(wan, "\r\n")] = 0;
  if (strcmp(wan, interface) || !strcmp(wan, "br0") ||
      !strcmp(wan, "br-iot") || !strcmp(wan, "br-guest")) goto out;
  if (platform_run(show, NULL, 0, current, sizeof(current), 2000) < 0) goto out;
  if (strncmp(current, "5000:", 5) && !strstr(current, "\n5000:")) {
    result = 0; /* First replay will see the new default route. */
    goto out;
  }
  model = calloc(1, sizeof(*model));
  if (!model || load_model(model) || wan_gateway(wan, gateway) != 1)
    goto out;
  for (unsigned i = 0; i < model->count; ++i) {
    if (strcmp(model->devices[i].via, "direct")) continue;
    if (route_line(&batch, "route replace default%s%s dev %s table %u metric 10",
                   *gateway ? " via " : "", gateway, wan, 200 + i)) goto out;
  }
  result = route_flush(&batch);
out:
  close_fd(&lock);
  free(model);
  return result;
}

static int policy_reconcile_wait(unsigned wait_ms, bool reservation) {
  uint64_t started = wait_ms ? boottime_ms() : 0;
  if (mgmt_boot_restore) return 0;
  struct policy_model *model = calloc(1, sizeof(*model));
  if (!model)
    return -1;
  int result = -1,
      lock = fixed_open("/run/phoebus-firewall.lock", O_CREAT | O_RDWR, 0600);
  struct stat st;
  if (lock < 0 || fstat(lock, &st) || !S_ISREG(st.st_mode) ||
      st.st_uid != (mgmt_test ? geteuid() : 0) || (st.st_mode & 0022) ||
      policy_lock(lock, wait_ms))
    goto done;
  policy_timing(&started, "policy-lock");
  if (load_model(model)) goto done;
  policy_timing(&started, "policy-model");
  result = reconcile_locked(model, wait_ms != 0, reservation);
  goto finished;
done:
  fprintf(stderr, "policy: lock-or-model failed (errno %d)\n", errno);
  safe_log("policy", "lock-or-model", 500, 0);
finished:
  close_fd(&lock);
  free(model);
  return result;
}

/* DHCP identities are volatile. Update only changed, non-reserved bindings;
 * do not flush flows, restart DNS or write flash on ordinary renewals. */
static int refresh_lease_addresses(struct policy_model *model) {
  bool changed = false;
  if (!model->count) return 0;
  struct lease_binding bindings[DEVICES_MAX] = {0};
  for (unsigned i = 0; i < model->count; i++) {
    unsigned char *mac = bindings[i].mac;
    if (*model->devices[i].ip &&
        inet_pton(AF_INET, model->devices[i].ip, &bindings[i].prior) != 1)
      return -1;
    if (sscanf(model->devices[i].mac, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
               mac, mac+1, mac+2, mac+3, mac+4, mac+5) != 6) return -1;
  }
  if (collect_bindings(bindings, model->count, NULL)) return -1;
  for (unsigned i = 0; i < model->count; i++) {
    struct device_policy *d = &model->devices[i];
    const char *ip = bindings[i].ip, *zone = bindings[i].zone;
    if (bindings[i].reassigned && (d->reserved || (*ip && !strcmp(ip, d->ip))))
      return -2;
    if (d->reserved || !*ip) continue;
    if (strcmp(ip, d->ip) || strcmp(zone, d->zone)) {
      strcpy(d->ip, ip); strcpy(d->zone, zone); changed = true;
    }
  }
  /* Never transfer a policy to a different MAC. An authoritative DHCP
   * reassignment can detach a stale dynamic address even when the new
   * owner has no policy row yet. Preserve restrictions for the old MAC. */
  bool stale[DEVICES_MAX] = {false};
  for (unsigned i = 0; i < model->count; i++) {
    struct device_policy *d = &model->devices[i];
    if (!bindings[i].reassigned || *bindings[i].ip) continue;
    if (d->reserved || !settings_enum(d->zone, zone_names, 3)) return -2;
    if (!d->blocked && !d->count && !d->fail_closed && !*d->exit_node &&
        !strcmp(d->zone,"home") && !strcmp(d->via,"direct") && !strcmp(d->mode,"all"))
      stale[i] = true;
    else
      d->ip[0] = 0;
    changed = true;
  }
  for (unsigned i = 0; i < model->count; i++) {
    if (stale[i] || !*model->devices[i].ip) continue;
    for (unsigned j = 0; j < i; j++)
      if (!stale[j] && !strcmp(model->devices[i].ip, model->devices[j].ip)) return -2;
  }
  unsigned kept = 0;
  for (unsigned i = 0; i < model->count; i++) {
    if (stale[i]) continue;
    if (kept != i) model->devices[kept] = model->devices[i];
    kept++;
  }
  if (kept < model->count) {
    memset(model->devices + kept, 0, (model->count - kept) * sizeof(model->devices[0]));
    model->count = kept;
    changed = true;
  }
  return changed ? 1 : 0;
}
int policy_refresh_leases(void) {
  struct policy_model *model = calloc(1, sizeof(*model));
  if (!model) return -1;
  int result = -1, lock = fixed_open("/run/phoebus-firewall.lock", O_CREAT|O_RDWR, 0600);
  struct stat st;
  if (lock < 0 || fstat(lock, &st) || !S_ISREG(st.st_mode) ||
      st.st_uid != (mgmt_test ? geteuid() : 0) || (st.st_mode & 0022) ||
      /* A lease worker runs outside the management event loop. Wait for
       * the initial SSH transaction instead of failing and retrying. */
      policy_lock(lock, 3000) || load_model(model)) goto out;
  int changed = refresh_lease_addresses(model);
  if (changed < 0) goto out;
  /* A killed worker or failed readback must not make mode 4 the next
   * worker's baseline. Keep the checkpoint in RAM until verified recovery. */
  const char *marker = RUNTIME "/mgmtd/lease-resume";
  char saved[4], path[768];
  int n = settings_read_file(marker, saved, sizeof(saved));
  if (n < 0 && errno != ENOENT) goto out;
  if (!changed && n < 0) { result = 0; goto out; }
  if (n >= 0 && (n != 1 || saved[0] < '0' || saved[0] > '6')) goto out;
  int mode = n == 1 ? saved[0] - '0' - 1 : settings_offload_current();
  if (mode < -1 || mode > 5) goto out;
  char *text = malloc(POLICY_TEXT + 1);
  if (!text) goto out;
  int length = model_json(model, text, POLICY_TEXT + 1);
  saved[0] = '0' + mode + 1;
  path_name(path, sizeof(path), marker);
  if (length >= 0 &&
      (n == 1 || !settings_put(RUNTIME "/mgmtd", "lease-resume", saved, 1, 0600)) &&
      !settings_offload_quiesce() && !reconcile_locked(model, false, false) &&
      !settings_put(RUNTIME "/mgmtd", "policy.json", text, (size_t)length, 0600) &&
      !settings_offload_restore(mode) && !unlink(path)) result = 0;
  free(text);
out:
  close_fd(&lock); free(model); return result;
}

int policy_reconcile(void) { return policy_reconcile_wait(0, false); }
int policy_reconcile_boot(void) { return policy_reconcile_wait(20000, false); }

#define ADAPTER(name, label)                                                   \
  static int name##_read(const char *t, char *o, size_t n) {                   \
    return policy_read_component(label, t, o, n);                              \
  }                                                                            \
  static int name##_prepare(const struct json *j, int p, const char *t,        \
                            const char *d) {                                   \
    return policy_prepare_component(label, j, p, t, d);                        \
  }
ADAPTER(forward, "forward")
ADAPTER(rules, "rules")
ADAPTER(deviceblock, "deviceblock")
ADAPTER(reserve, "reserve")
ADAPTER(device_route, "device-route")
const struct settings_adapter policy_adapters[] = {
    {"forward", true, forward_read, forward_prepare, policy_apply, NULL},
    {"rules", true, rules_read, rules_prepare, policy_apply, NULL},
    {"deviceblock", true, deviceblock_read, deviceblock_prepare, policy_apply,
     NULL},
    {"reserve", true, reserve_read, reserve_prepare, policy_apply, NULL},
    {"device-route", true, device_route_read, device_route_prepare,
     policy_apply, NULL}};
const size_t policy_adapter_count =
    sizeof(policy_adapters) / sizeof(policy_adapters[0]);
