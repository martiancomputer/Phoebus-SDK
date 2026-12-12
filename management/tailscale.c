/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "platform.h"
#include "policy.h"
#include "settings.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static const char *tailscale_state_path(void) {
  return !persistent_configuration() ?
      "/run/tailscale/state" : "/data/tailscale/state";
}
#define TS_SOCKET "/run/tailscale/tailscaled.sock"
#define TS_RESPONSE_MAX 65536
#define TS_PREFS_CACHE "/etc/router-mgmt/tailscale-prefs.json"
static unsigned registration_step;
static uint64_t registration_deadline, registration_next;
static bool registration_failed;

/* LocalAPI is root-only. Authentication keys and prefs responses stay private.
 * Body framing is decoded before JSON parsing, including net/http chunking. */
static int local_request(const char *method, const char *endpoint,
                         const char *body, char *output, size_t capacity) {
  struct sockaddr_un address = {.sun_family = AF_UNIX};
  char path[768];
  path_name(path, sizeof(path), TS_SOCKET);
  if (strlen(path) >= sizeof(address.sun_path))
    return -1;
  struct stat st;
  if (lstat(path, &st) || !S_ISSOCK(st.st_mode) ||
      st.st_uid != (mgmt_test ? geteuid() : 0))
    return -1;
  strcpy(address.sun_path, path);
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return -1;
  int connected = connect(fd, (void *)&address, sizeof(address));
  if (connected && errno != EINPROGRESS) {
    close_fd(&fd);
    return -1;
  }
  size_t body_size = body ? strlen(body) : 0;
  char request[4096];
  int length =
      snprintf(request, sizeof(request),
               "%s /localapi/v0/%s HTTP/1.1\r\nHost: local-tailscaled.sock\r\n"
               "Connection: close\r\nContent-Type: "
               "application/json\r\nContent-Length: %zu\r\n\r\n%s",
               method, endpoint, body_size, body ? body : "");
  if (length < 0 || (size_t)length >= sizeof(request)) {
    close_fd(&fd);
    return -1;
  }
  char *response = calloc(1, TS_RESPONSE_MAX + 8193);
  if (!response) {
    close_fd(&fd);
    return -1;
  }
  size_t sent = 0, received = 0;
  uint64_t deadline = boottime_ms() + 800;
  bool complete = false;
  while (boottime_ms() < deadline) {
    struct pollfd p = {.fd = fd,
                       .events = sent < (size_t)length ? POLLOUT : POLLIN};
    if (poll(&p, 1, 25) <= 0)
      continue;
    if (sent < (size_t)length && (p.revents & POLLOUT)) {
      ssize_t n = send(fd, request + sent, (size_t)length - sent, MSG_NOSIGNAL);
      if (n > 0)
        sent += (size_t)n;
      else if (errno != EAGAIN && errno != EINTR)
        break;
    } else if (p.revents & (POLLIN | POLLHUP)) {
      ssize_t n =
          recv(fd, response + received, TS_RESPONSE_MAX + 8192 - received, 0);
      if (n > 0)
        received += (size_t)n;
      else if (!n) {
        complete = true;
        break;
      } else if (errno != EAGAIN && errno != EINTR)
        break;
      if (received == TS_RESPONSE_MAX + 8192)
        break;
    } else if (p.revents & (POLLERR | POLLNVAL))
      break;
  }
  close_fd(&fd);
  int result = -1, code = 0;
  char *header_end = strstr(response, "\r\n\r\n");
  if (complete && header_end && sscanf(response, "HTTP/1.%*u %d", &code) == 1 &&
      code >= 200 && code < 300) {
    char *data = header_end + 4;
    size_t remaining = received - (size_t)(data - response), used = 0;
    *header_end = 0;
    if (strcasestr(response, "\nTransfer-Encoding: chunked")) {
      while (remaining) {
        char *end = NULL;
        errno = 0;
        unsigned long chunk = strtoul(data, &end, 16);
        if (errno || end == data || end + 2 > data + remaining ||
            end[0] != '\r' || end[1] != '\n')
          break;
        size_t prefix = (size_t)(end + 2 - data);
        if (!chunk) {
          result = (int)used;
          break;
        }
        if (chunk > remaining - prefix || remaining - prefix - chunk < 2 ||
            data[prefix + chunk] != '\r' || data[prefix + chunk + 1] != '\n' ||
            chunk >= capacity - used)
          break;
        memcpy(output + used, data + prefix, chunk);
        used += chunk;
        size_t consumed = prefix + chunk + 2;
        data += consumed;
        remaining -= consumed;
      }
    } else if (remaining < capacity) {
      memcpy(output, data, remaining);
      result = (int)remaining;
    }
    if (result >= 0)
      output[result] = 0;
  }
  explicit_bzero(response, TS_RESPONSE_MAX + 8193);
  free(response);
  explicit_bzero(request, sizeof(request));
  return result;
}

static int service(bool enabled) {
  const char *const argv[] = {"/bin/s6-svc", enabled ? "-u" : "-d",
                              "/run/service/tailscaled", NULL};
  char output[128];
  return platform_run(argv, NULL, 0, output, sizeof(output), 500) < 0 ? -1 : 0;
}

static int selected_prefs(char *output, size_t capacity) {
  char raw[8192];
  int n = local_request("GET", "prefs", NULL, raw, sizeof(raw));
  struct json j;
  if (n < 0 || json_parse(&j, raw, (size_t)n)) {
    explicit_bzero(raw, sizeof(raw));
    return -1;
  }
  const char *const booleans[] = {
      "WantRunning", "RouteAll", "ExitNodeAllowLANAccess",
      "ShieldsUp",   "CorpDNS",  "RunSSH"};
  struct buffer b;
  buffer_init(&b, output, capacity);
  buffer_printf(&b, "{");
  for (unsigned i = 0; i < sizeof(booleans) / sizeof(booleans[0]); i++) {
    int t = json_get(&j, 0, booleans[i]);
    bool enabled = t >= 0 && j.t[t].type == 'p' &&
                   j.t[t].end - j.t[t].start == 4 &&
                   !memcmp(j.s + j.t[t].start, "true", 4);
    buffer_printf(&b, "%s\"%s\":%s,\"%sSet\":true", i ? "," : "", booleans[i],
                  enabled ? "true" : "false", booleans[i]);
  }
  char exit_ip[INET6_ADDRSTRLEN] = "", exit_id[128] = "";
  (void)json_string(&j, json_get(&j, 0, "ExitNodeID"), exit_id,
                    sizeof(exit_id));
  (void)json_string(&j, json_get(&j, 0, "ExitNodeIP"), exit_ip,
                    sizeof(exit_ip));
  buffer_printf(&b, ",\"ExitNodeIP\":");
  buffer_string(&b, exit_ip);
  buffer_printf(&b, ",\"ExitNodeIPSet\":true,\"ExitNodeID\":");
  buffer_string(&b, exit_id);
  buffer_printf(&b, ",\"ExitNodeIDSet\":true,\"NetfilterMode\":0,"
                    "\"NetfilterModeSet\":true,\"AdvertiseRoutes\":");
  int routes = json_get(&j, 0, "AdvertiseRoutes");
  if (routes >= 0 && j.t[routes].type == '[') {
    size_t length = (size_t)(j.t[routes].end - j.t[routes].start);
    if (length > 1024)
      b.failed = true;
    else
      buffer_printf(&b, "%.*s", (int)length, raw + j.t[routes].start);
  } else
    buffer_printf(&b, "[]");
  buffer_printf(&b, ",\"AdvertiseRoutesSet\":true}");
  explicit_bzero(raw, sizeof(raw));
  return b.failed ? -1 : (int)b.used;
}

static int configured_prefs(char *output, size_t capacity) {
  int result = selected_prefs(output, capacity);
  return result >= 0 ? result
                     : settings_read_file(TS_PREFS_CACHE, output, capacity);
}

static int home_subnet(char *output, size_t capacity) {
#ifdef MGMT_TEST
  if (mgmt_test) {
    snprintf(output, capacity, "192.0.2.0/24");
    return 0;
  }
#endif
  struct ifaddrs *addresses = NULL;
  if (getifaddrs(&addresses))
    return -1;
  int result = -1;
  for (struct ifaddrs *a = addresses; a; a = a->ifa_next) {
    if (!a->ifa_addr || !a->ifa_netmask || strcmp(a->ifa_name, "br0") ||
        a->ifa_addr->sa_family != AF_INET)
      continue;
    uint32_t ip = ((struct sockaddr_in *)a->ifa_addr)->sin_addr.s_addr;
    uint32_t mask = ((struct sockaddr_in *)a->ifa_netmask)->sin_addr.s_addr;
    struct in_addr network = {.s_addr = ip & mask};
    char text[INET_ADDRSTRLEN];
    unsigned bits = 0;
    uint32_t m = ntohl(mask);
    while (m & 0x80000000u) {
      bits++;
      m <<= 1;
    }
    if (m || !inet_ntop(AF_INET, &network, text, sizeof(text)))
      continue;
    int n = snprintf(output, capacity, "%s/%u", text, bits);
    result = n > 0 && (size_t)n < capacity ? 0 : -1;
    break;
  }
  freeifaddrs(addresses);
  return result;
}

/* Tailscale replaces ExitNodeIP with the peer's stable ID after selection.
 * Snapshots retain that ID. Resolve its display address through the netmap,
 * including offline peers, instead of treating an empty IP as Direct WAN. */
static int exit_address(const struct json *prefs, char *output,
                        size_t capacity) {
  char id[128] = "";
  output[0] = 0;
  (void)json_string(prefs, json_get(prefs, 0, "ExitNodeIP"), output, capacity);
  if (*output)
    return settings_ipv4(output) || settings_ipv6(output) ? 0 : -1;
  (void)json_string(prefs, json_get(prefs, 0, "ExitNodeID"), id, sizeof(id));
  if (!*id)
    return 0;
  char *raw = calloc(1, TS_RESPONSE_MAX);
  struct json status;
  if (!raw)
    return -1;
  int n = local_request("GET", "status", NULL, raw, TS_RESPONSE_MAX),
      result = -1;
  if (n < 0 || json_parse(&status, raw, (size_t)n))
    goto done;
  int peers = json_get(&status, 0, "Peer");
  if (peers < 0 || status.t[peers].type != '{')
    goto done;
  for (int key = peers + 1; key < status.t[peers].next;) {
    int peer = key + 1;
    char candidate_id[128] = "";
    if (peer >= status.count)
      break;
    (void)json_string(&status, json_get(&status, peer, "ID"), candidate_id,
                      sizeof(candidate_id));
    if (!strcmp(id, candidate_id)) {
      int addresses = json_get(&status, peer, "TailscaleIPs");
      if (addresses < 0 || status.t[addresses].type != '[')
        break;
      for (int entry = addresses + 1; entry < status.t[addresses].next;
           entry = status.t[entry].next) {
        char ip[INET6_ADDRSTRLEN];
        if (json_string(&status, entry, ip, sizeof(ip)) > 0 &&
            (settings_ipv4(ip) || (!*output && settings_ipv6(ip)))) {
          if (strlen(ip) >= capacity)
            break;
          strcpy(output, ip);
          result = 0;
          if (settings_ipv4(ip))
            break;
        }
      }
      break;
    }
    key = status.t[peer].next;
  }
done:
  explicit_bzero(raw, TS_RESPONSE_MAX);
  free(raw);
  return result;
}

static bool advertises_route(const struct json *prefs, const char *prefix) {
  int routes = json_get(prefs, 0, "AdvertiseRoutes");
  if (routes < 0 || prefs->t[routes].type != '[')
    return false;
  for (int entry = routes + 1; entry < prefs->t[routes].next;
       entry = prefs->t[entry].next) {
    char value[64];
    if (json_string(prefs, entry, value, sizeof(value)) >= 0 &&
        !strcmp(value, prefix))
      return true;
  }
  return false;
}

static int tailscale_read(const char *target, char *output, size_t capacity) {
  if (*target && strcmp(target, "router"))
    return -1;
  char raw[4096];
  int n = configured_prefs(raw, sizeof(raw));
  if (n < 0) {
    char socket_path[768];
    struct stat state;
    path_name(socket_path, sizeof(socket_path), TS_SOCKET);
    if (!lstat(socket_path, &state))
      return -1;
    if (errno != ENOENT)
      return -1;
    return snprintf(output, capacity,
                    "{\"enabled\":false,\"shieldsUp\":false,\"advertiseHome\":false,"
                    "\"advertiseExit\":false,\"acceptRoutes\":false,"
                    "\"exitNode\":\"\",\"allowLanAccess\":false}");
  }
  struct json j;
  if (json_parse(&j, raw, (size_t)n))
    return -1;
  bool enabled = false, accept = false, lan = false;
  int t = json_get(&j, 0, "WantRunning");
  enabled = t >= 0 && j.t[t].type == 'p' && j.t[t].end - j.t[t].start == 4 &&
            !memcmp(j.s + j.t[t].start, "true", 4);
  t = json_get(&j, 0, "RouteAll");
  accept = t >= 0 && j.t[t].type == 'p' && j.t[t].end - j.t[t].start == 4 &&
           !memcmp(j.s + j.t[t].start, "true", 4);
  t = json_get(&j, 0, "ExitNodeAllowLANAccess");
  lan = t >= 0 && j.t[t].type == 'p' && j.t[t].end - j.t[t].start == 4 &&
        !memcmp(j.s + j.t[t].start, "true", 4);
  char ip[INET6_ADDRSTRLEN] = "";
  if (exit_address(&j, ip, sizeof(ip))) {
    explicit_bzero(raw, sizeof(raw));
    return -1;
  }
  char subnet[64];
  bool advertise =
      !home_subnet(subnet, sizeof(subnet)) && advertises_route(&j, subnet);
  bool advertise_exit =
      advertises_route(&j, "0.0.0.0/0") && advertises_route(&j, "::/0");
  struct buffer b;
  buffer_init(&b, output, capacity);
  buffer_printf(&b,
                "{\"enabled\":%s,\"advertiseHome\":%s,\"advertiseExit\":%s,"
                "\"acceptRoutes\":%s,\"exitNode\":",
                enabled ? "true" : "false", advertise ? "true" : "false",
                advertise_exit ? "true" : "false", accept ? "true" : "false");
  buffer_string(&b, ip);
  bool shields = false;
  if (json_get(&j, 0, "ShieldsUp") >= 0 &&
      settings_boolean(&j, 0, "ShieldsUp", &shields)) return -1;
  buffer_printf(&b, ",\"allowLanAccess\":%s,\"shieldsUp\":%s}",
                lan ? "true" : "false", shields ? "true" : "false");
  explicit_bzero(raw, sizeof(raw));
  return b.failed ? -1 : (int)b.used;
}

static const char *const forwarding_paths[] = {
    "/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"};
static const char *const forwarding_snapshots[] = {"ts-forward4",
                                                   "ts-forward6"};
static int forwarding_flags(const char *directory, bool rollback) {
  for (unsigned i = 0; i < 2; i++) {
    char value[8] = "1\n";
    int length = 2;
    if (rollback) {
      length = settings_get(directory, forwarding_snapshots[i], value,
                            sizeof(value));
      if (length < 0 && errno == ENOENT)
        continue; /* Older transaction snapshots. */
      if (length < 1 || (value[0] != '0' && value[0] != '1') ||
          (length != 1 && (length != 2 || value[1] != '\n')))
        return -1;
    }
    int fd = fixed_open(forwarding_paths[i], O_WRONLY, 0);
    if (fd < 0)
      return -1;
    int result = full_write(fd, value, (size_t)length);
    close_fd(&fd);
    char observed[8];
    if (result ||
        read_small(forwarding_paths[i], observed, sizeof(observed)) < 1 ||
        observed[0] != value[0])
      return -1;
  }
  return 0;
}

static int tailscale_prepare(const struct json *j, int params,
                             const char *target, const char *directory) {
  const char *const keys[] = {"enabled",  "advertiseHome",  "acceptRoutes",
                              "exitNode", "allowLanAccess", "advertiseExit", "shieldsUp"};
  bool shields = false, has_shields = json_get(j, params, "shieldsUp") >= 0;
  bool enabled, advertise, accept, lan, advertise_exit = false;
  bool has_exit = json_get(j, params, "advertiseExit") >= 0;
  char ip[INET6_ADDRSTRLEN];
  if ((*target && strcmp(target, "router")) ||
      json_keys(j, params, keys, has_shields ? 7 : has_exit ? 6 : 5) ||
      (has_shields && settings_boolean(j, params, "shieldsUp", &shields)) ||
      (has_exit &&
       settings_boolean(j, params, "advertiseExit", &advertise_exit)) ||
      settings_boolean(j, params, "enabled", &enabled) ||
      settings_boolean(j, params, "advertiseHome", &advertise) ||
      settings_boolean(j, params, "acceptRoutes", &accept) ||
      settings_boolean(j, params, "allowLanAccess", &lan) ||
      settings_string(j, params, "exitNode", ip, sizeof(ip), false) < 0 ||
      (*ip && !settings_ipv4(ip) && !settings_ipv6(ip)) || (*ip && !lan))
    return -1;
  for (unsigned i = 0; i < 2; i++) {
    char value[8];
    int length = read_small(forwarding_paths[i], value, sizeof(value));
    if (length < 1 || settings_put(directory, forwarding_snapshots[i], value,
                                   (size_t)length, 0600))
      return -1;
  }
  char previous[4096];
  int n = selected_prefs(previous, sizeof(previous));
  bool was_stopped = n < 0;
  if (was_stopped)
    n = settings_read_file(TS_PREFS_CACHE, previous, sizeof(previous));
  if (n < 0) {
    char state_path[768];
    struct stat state;
    path_name(state_path, sizeof(state_path), tailscale_state_path());
    if (!lstat(state_path, &state) || errno != ENOENT)
      return -1;
  }
  if (settings_snapshot_file(directory, "tailscale-cache", TS_PREFS_CACHE) ||
      (was_stopped && settings_snapshot_file(directory, "tailscale-state",
                                             tailscale_state_path())))
    return -1;
  if (settings_put(directory, "tailscale-started", was_stopped ? "0" : "1", 1,
                   0600))
    return -1;
  if (n < 0)
    strcpy(previous,
           "{\"WantRunning\":false,\"WantRunningSet\":true,\"RouteAll\":false,"
           "\"RouteAllSet\":true,\"ExitNodeIP\":\"\",\"ExitNodeIPSet\":true,"
           "\"ExitNodeID\":\"\",\"ExitNodeIDSet\":true,\"AdvertiseRoutes\":[],"
           "\"AdvertiseRoutesSet\":true,\"NetfilterMode\":0,"
           "\"NetfilterModeSet\":true}");
  if (settings_put(directory, "tailscale-previous", previous, strlen(previous),
                   0600))
    return -1;
  struct json old_prefs;
  if (json_parse(&old_prefs, previous, strlen(previous)))
    return -1;
  /* Older clients never selected an inbound policy. Preserve it independently
   * of subnet and exit advertisements, including on rollback. */
  if (!has_shields && json_get(&old_prefs, 0, "ShieldsUp") >= 0 &&
      settings_boolean(&old_prefs, 0, "ShieldsUp", &shields)) return -1;
  if (!has_exit)
    advertise_exit = advertises_route(&old_prefs, "0.0.0.0/0") &&
                     advertises_route(&old_prefs, "::/0");
  char candidate[2048], subnet[64];
  if (home_subnet(subnet, sizeof(subnet)))
    return -1;
  struct buffer b;
  buffer_init(&b, candidate, sizeof(candidate));
  buffer_printf(&b,
                "{\"WantRunning\":%s,\"WantRunningSet\":true,\"RouteAll\":%s,"
                "\"RouteAllSet\":true,\"ExitNodeIP\":",
                enabled ? "true" : "false", accept ? "true" : "false");
  buffer_string(&b, ip);
  buffer_printf(
      &b,
      ",\"ExitNodeIPSet\":true,\"ExitNodeID\":\"\",\"ExitNodeIDSet\":true,"
      "\"ExitNodeAllowLANAccess\":%s,\"ExitNodeAllowLANAccessSet\":true,"
      "\"CorpDNS\":false,\"CorpDNSSet\":true,\"RunSSH\":false,\"RunSSHSet\":"
      "true,\"NetfilterMode\":0,\"NetfilterModeSet\":true,\"AdvertiseRoutes\":"
      "[",
      lan ? "true" : "false");
  bool first = true;
  if (advertise) {
    buffer_string(&b, subnet);
    first = false;
  }
  if (advertise_exit) {
    buffer_printf(&b, "%s\"0.0.0.0/0\",\"::/0\"", first ? "" : ",");
    first = false;
  }
  /* Preserve routes configured outside the Home/exit controls. */
  int old_routes = json_get(&old_prefs, 0, "AdvertiseRoutes");
  if (old_routes >= 0 && old_prefs.t[old_routes].type == '[')
    for (int entry = old_routes + 1; entry < old_prefs.t[old_routes].next;
         entry = old_prefs.t[entry].next) {
      char prefix[64];
      if (json_string(&old_prefs, entry, prefix, sizeof(prefix)) < 0)
        return -1;
      if (!strcmp(prefix, subnet) || !strcmp(prefix, "0.0.0.0/0") ||
          !strcmp(prefix, "::/0"))
        continue;
      if (!settings_cidr(prefix, AF_INET) && !settings_cidr(prefix, AF_INET6))
        return -1;
      buffer_printf(&b, "%s", first ? "" : ",");
      buffer_string(&b, prefix);
      first = false;
    }
  buffer_printf(
      &b,
      "],\"AdvertiseRoutesSet\":true,\"ShieldsUp\":%s,\"ShieldsUpSet\":true}",
      shields ? "true" : "false");
  if (b.failed ||
      settings_put(directory, "tailscale-candidate", candidate, b.used, 0600))
    return -1;
  return 0;
}

static int tailscale_apply_failure(const char *directory, const char *stage) {
  (void)settings_put(directory, "adapter-failure", stage, strlen(stage), 0600);
  safe_log("configd", stage, 503, 0);
  return -1;
}

static int tailscale_apply(const char *target, const char *directory,
                           bool rollback) {
  (void)target;
  char prefs[4096], reply[8192];
  char started[8];
  if (settings_get(directory, "tailscale-started", started, sizeof(started)) <
      0)
    return -1;
  if (rollback && started[0] == '0') {
    if (service(false))
      return -1;
    const char *const wait[] = {"/bin/s6-svwait",          "-d", "-t", "3000",
                                "/run/service/tailscaled", NULL};
    if (platform_run(wait, NULL, 0, reply, sizeof(reply), 3500) < 0)
      return -1;
    if (settings_restore_file(directory, "tailscale-state",
                              tailscale_state_path()) ||
        settings_restore_file(directory, "tailscale-cache", TS_PREFS_CACHE))
      return -1;
    if (forwarding_flags(directory, true))
      return -1;
    return policy_reconcile();
  }
  int n = settings_get(directory,
                       rollback ? "tailscale-previous" : "tailscale-candidate",
                       prefs, sizeof(prefs));
  if (n < 0)
    return -1;
  struct json j;
  if (json_parse(&j, prefs, (size_t)n))
    return -1;
  int t = json_get(&j, 0, "WantRunning");
  bool enabled = t >= 0 && j.t[t].type == 'p' &&
                 j.t[t].end - j.t[t].start == 4 &&
                 !memcmp(j.s + j.t[t].start, "true", 4);
  if (service(true))
    return tailscale_apply_failure(directory, "tailscale_service_start_failed");
  uint64_t ready_deadline = boottime_ms() + 5000;
  int result;
  const char *stage = "tailscale_ready_failed";
  do {
    result = local_request("GET", "prefs", NULL, reply, sizeof(reply));
    if (result >= 0)
      break;
    usleep(100000);
  } while (boottime_ms() < ready_deadline);
  if (result >= 0) {
    stage = "tailscale_preferences_failed";
    result = local_request("PATCH", "prefs", prefs, reply, sizeof(reply));
  }
  if (result >= 0 && enabled) {
    stage = "tailscale_start_failed";
    result = local_request("POST", "start", "{}", reply, sizeof(reply));
  }
  int routes = json_get(&j, 0, "AdvertiseRoutes");
  if (result >= 0 &&
      (rollback || (enabled && routes >= 0 && j.t[routes].type == '[' &&
                    j.t[routes].count)) &&
      forwarding_flags(directory, rollback)) {
    stage = "tailscale_forwarding_failed";
    result = -1;
  }
  if (result >= 0 && platform_write(TS_PREFS_CACHE, prefs, (size_t)n, 0600)) {
    stage = "tailscale_cache_write_failed";
    result = -1;
  }
  if (result >= 0 && !enabled && service(false)) {
    stage = "tailscale_stop_failed";
    result = -1;
  }
  if (result >= 0 && enabled && advertises_route(&j, "0.0.0.0/0") &&
      advertises_route(&j, "::/0")) {
    /* LocalAPI start acknowledges before PeerAPI listeners are available.
     * Policy installation requires the verified listener addresses/ports. */
    uint64_t deadline = boottime_ms() + 10000;
    bool ready = false;
    do {
      char address4[INET_ADDRSTRLEN], address6[INET6_ADDRSTRLEN];
      int port4 = tailscale_peerapi_endpoint(AF_INET, address4, sizeof(address4));
      int port6 = tailscale_peerapi_endpoint(AF_INET6, address6, sizeof(address6));
      if (port4 == -2 || port6 == -2) {
        stage = "tailscale_login_required";
        result = -1;
        break;
      }
      if (port4 == -3 || port6 == -3) {
        stage = "tailscale_approval_required";
        result = -1;
        break;
      }
      ready = port4 >= 0 && port6 >= 0 && (port4 || port6);
      if (ready)
        break;
      usleep(100000);
    } while (boottime_ms() < deadline);
    if (!ready && result >= 0) {
      stage = "tailscale_peerapi_not_ready";
      result = -1;
    }
  }
  if (result >= 0 && policy_reconcile()) {
    stage = "tailscale_policy_failed";
    result = -1;
  }
  explicit_bzero(prefs, sizeof(prefs));
  explicit_bzero(reply, sizeof(reply));
  return result < 0 ? tailscale_apply_failure(directory, stage) : 0;
}

const struct settings_adapter tailscale_adapters[] = {
    {.component = "tailscale",
     .policy_sensitive = true,
     .read = tailscale_read,
     .prepare = tailscale_prepare,
     .apply = tailscale_apply}};
const size_t tailscale_adapters_count =
    sizeof(tailscale_adapters) / sizeof(tailscale_adapters[0]);

/* Coalesced network events arm a finite retry window, never an idle poller.
 * Only the existing supervisor calls this tick, after transaction recovery.
 */
static unsigned peerapi_attempts;
static uint64_t peerapi_next, peerapi_deadline;
static char peerapi_applied[256];
static void peerapi_event(uint64_t now) {
  if (peerapi_attempts && now < peerapi_deadline) return;
  peerapi_attempts = 15;
  peerapi_next = now;
  peerapi_deadline = now + 30000;
}
void tailscale_network_event(void) { peerapi_event(boottime_ms()); }
static uint64_t peerapi_tick(uint64_t now) {
  if (!peerapi_attempts) return UINT64_MAX;
  if (now >= peerapi_deadline) { peerapi_attempts = 0; return UINT64_MAX; }
  if (now < peerapi_next) return peerapi_next;
  peerapi_attempts--;
  peerapi_next = now + 2000;
  char ready[2];
  if (read_small(RUNTIME "/config-restored", ready, sizeof(ready)) < 0 ||
      settings_busy() || wifi_busy() || settings_recovery_required())
    goto retry;
  int enabled = tailscale_advertises_exit();
  if (!enabled) {
    peerapi_applied[0] = 0;
    peerapi_attempts = 0;
    return UINT64_MAX;
  }
  if (enabled < 0) goto retry;
  char address4[INET_ADDRSTRLEN] = "", address6[INET6_ADDRSTRLEN] = "";
  int port4 = tailscale_peerapi_endpoint(AF_INET, address4, sizeof(address4));
  int port6 = tailscale_peerapi_endpoint(AF_INET6, address6, sizeof(address6));
  if (port4 < 0 || port6 < 0) goto retry;
  char current[256] = "";
  if (port4 || port6)
    snprintf(current, sizeof(current), "%s:%d/%s:%d", address4, port4, address6, port6);
  if (strcmp(current, peerapi_applied)) {
    /* Existing firewall locking serializes with all other policy writers.
     * Failed reconciliation must not cache an endpoint; retries remain bounded.
     */
    if (policy_reconcile()) goto retry;
    strcpy(peerapi_applied, current);
  }
  if (port4 || port6) { peerapi_attempts = 0; return UINT64_MAX; }
retry:
  return peerapi_attempts ? peerapi_next : UINT64_MAX;
}
#ifdef MGMT_TEST
void tailscale_test_network_event(uint64_t now) { peerapi_event(now); }
uint64_t tailscale_test_network_tick(uint64_t now) { return peerapi_tick(now); }
#endif

static uint64_t registration_tick(void) {
  if (!registration_step)
    return UINT64_MAX;
  uint64_t now = boottime_ms();
  if (now >= registration_deadline) {
    registration_step = 0;
    registration_failed = true;
    return UINT64_MAX;
  }
  if (now < registration_next)
    return registration_next;
  char reply[4096];
  int result = -1;
  if (registration_step == 1) {
    result = local_request("PATCH", "prefs",
                           "{\"WantRunning\":true,\"WantRunningSet\":true,"
                           "\"CorpDNS\":false,\"CorpDNSSet\":true,"
                           "\"RunSSH\":"
                           "false,\"RunSSHSet\":true,"
                           "\"NetfilterMode\":0,\"NetfilterModeSet\":true}",
                           reply, sizeof(reply));
  } else if (registration_step == 2)
    result = local_request("POST", "start", "{}", reply, sizeof(reply));
  else
    result =
        local_request("POST", "login-interactive", NULL, reply, sizeof(reply));
  explicit_bzero(reply, sizeof(reply));
  if (result >= 0) {
    registration_step++;
    if (registration_step > 3) {
      registration_step = 0;
      char prefs[4096];
      int length = selected_prefs(prefs, sizeof(prefs));
      if (length < 0 ||
          platform_write(TS_PREFS_CACHE, prefs, (size_t)length, 0600))
        registration_failed = true;
      explicit_bzero(prefs, sizeof(prefs));
    }
  }
  registration_next = boottime_ms() + 250;
  return registration_step ? registration_next : UINT64_MAX;
}

uint64_t platform_tick(void) {
  uint64_t registration = registration_tick();
  uint64_t network = peerapi_tick(boottime_ms());
  return registration < network ? registration : network;
}

static void copy_string(const struct json *j, int object, const char *key,
                        struct buffer *output, const char *label,
                        size_t limit) {
  char value[513];
  int n = json_string(j, json_get(j, object, key), value, sizeof(value));
  buffer_printf(output, ",\"%s\":", label);
  if (n >= 0 && (size_t)n <= limit)
    buffer_string(output, value);
  else
    buffer_printf(output, "null");
}

static int status_json(char *output, size_t capacity) {
  char *reply = calloc(1, TS_RESPONSE_MAX);
  if (!reply)
    return -1;
  int n = local_request("GET", "status", NULL, reply, TS_RESPONSE_MAX);
  struct json j;
  struct buffer b;
  buffer_init(&b, output, capacity);
  if (n < 0 || json_parse(&j, reply, (size_t)n)) {
    char socket_path[768];
    struct stat state;
    path_name(socket_path, sizeof(socket_path), TS_SOCKET);
    bool unavailable = !lstat(socket_path, &state);
    buffer_printf(&b,
                  "{\"available\":true,\"enabled\":%s,\"connected\":false,"
                  "\"state\":\"%s\",\"auth_url\":null,\"peers\":[]}",
                  registration_step ? "true" : "false",
                  unavailable && !registration_step ? "status_unavailable"
                  : registration_failed             ? "start_failed"
                  : registration_step               ? "starting"
                                                    : "stopped");
  } else {
    char state[48] = "", url[513] = "";
    (void)json_string(&j, json_get(&j, 0, "BackendState"), state,
                      sizeof(state));
    (void)json_string(&j, json_get(&j, 0, "AuthURL"), url, sizeof(url));
    buffer_printf(
        &b, "{\"available\":true,\"enabled\":true,\"connected\":%s,\"state\":",
        !strcmp(state, "Running") ? "true" : "false");
    buffer_string(&b, state);
    buffer_printf(&b, ",\"auth_url\":");
    if (!strncmp(url, "https://login.tailscale.com/a/",
                 sizeof("https://login.tailscale.com/a/") - 1) &&
        !strpbrk(url, "\r\n\t <>\""))
      buffer_string(&b, url);
    else
      buffer_printf(&b, "null");
    copy_string(&j, 0, "Version", &b, "version", 100);
    int self = json_get(&j, 0, "Self");
    copy_string(&j, self, "HostName", &b, "node", 100);
    copy_string(&j, self, "DNSName", &b, "fqdn", 253);
    int tailnet = json_get(&j, 0, "CurrentTailnet");
    copy_string(&j, tailnet, "Name", &b, "tailnet", 253);
    int ips = json_get(&j, 0, "TailscaleIPs");
    buffer_printf(&b, ",\"addresses\":[");
    if (ips >= 0 && j.t[ips].type == '[') {
      bool first = true;
      for (int t = ips + 1; t < j.t[ips].next; t = j.t[t].next) {
        char ip[INET6_ADDRSTRLEN];
        unsigned char raw[16];
        if (json_string(&j, t, ip, sizeof(ip)) > 0 &&
            (inet_pton(AF_INET, ip, raw) == 1 ||
             inet_pton(AF_INET6, ip, raw) == 1)) {
          if (!first)
            buffer_printf(&b, ",");
          first = false;
          buffer_string(&b, ip);
        }
      }
    }
    buffer_printf(&b, "],\"peers\":[");
    int peers = json_get(&j, 0, "Peer");
    unsigned count = 0;
    if (peers >= 0 && j.t[peers].type == '{') {
      for (int key = peers + 1; key < j.t[peers].next && count < 12;) {
        int peer = key + 1;
        if (peer >= j.count)
          break;
        if (count++)
          buffer_printf(&b, ",");
        buffer_printf(&b, "{\"id\":");
        char id[100];
        if (json_string(&j, key, id, sizeof(id)) < 0)
          id[0] = 0;
        buffer_string(&b, id);
        copy_string(&j, peer, "HostName", &b, "name", 100);
        copy_string(&j, peer, "DNSName", &b, "fqdn", 253);
        copy_string(&j, peer, "OS", &b, "os", 80);
        copy_string(&j, peer, "LastSeen", &b, "lastSeen", 64);
        copy_string(&j, peer, "Relay", &b, "path", 64);
        bool online = false, exit = false;
        (void)settings_boolean(&j, peer, "Online", &online);
        (void)settings_boolean(&j, peer, "ExitNodeOption", &exit);
        buffer_printf(&b,
                      ",\"online\":%s,\"exit\":%s,\"approved\":true,\"ipv4\":",
                      online ? "true" : "false", exit ? "true" : "false");
        int addresses = json_get(&j, peer, "TailscaleIPs");
        char ip[INET6_ADDRSTRLEN] = "", ip6[INET6_ADDRSTRLEN] = "";
        if (addresses >= 0 && j.t[addresses].type == '[')
          for (int i = addresses + 1; i < j.t[addresses].next;
               i = j.t[i].next) {
            char candidate[INET6_ADDRSTRLEN];
            if (json_string(&j,i,candidate,sizeof(candidate)) <= 0) continue;
            if (!*ip && settings_ipv4(candidate)) strcpy(ip,candidate);
            if (!*ip6 && settings_ipv6(candidate)) strcpy(ip6,candidate);
          }
        buffer_string(&b, ip);
        buffer_printf(&b, ",\"ipv6\":");
        buffer_string(&b, ip6);
        buffer_printf(&b, "}");
        key = j.t[peer].next;
      }
    }
    buffer_printf(&b, "],\"peer_limit\":12}");
  }
  explicit_bzero(reply, TS_RESPONSE_MAX);
  free(reply);
  return b.failed ? -1 : (int)b.used;
}

int tailscale_operation(const char *operation, const struct json *j, int params,
                        char *output, size_t capacity) {
  if (json_keys(j, params, NULL, 0))
    return -1;
  if (!strcmp(operation, "tailscale.login")) {
    if (service(true))
      return -1;
    registration_step = 1;
    registration_next = boottime_ms();
    registration_deadline = registration_next + 30000;
    registration_failed = false;
  } else if (!strcmp(operation, "tailscale.logout")) {
    char reply[4096];
    int n = local_request("POST", "logout", NULL, reply, sizeof(reply));
    explicit_bzero(reply, sizeof(reply));
    if (n < 0)
      return -1;
    registration_step = 0;
  } else if (!strcmp(operation, "tailscale.stop")) {
    registration_step = 0;
    if (service(false))
      return -1;
  } else if (strcmp(operation, "tailscale.status"))
    return -1;
  return status_json(output, capacity);
}

bool tailscale_exit_matches(const char *ip) {
  char prefs[4096];
  int length = selected_prefs(prefs, sizeof(prefs));
  struct json json;
  char selected[INET6_ADDRSTRLEN];
  bool running = false;
  bool matches = length > 0 && !json_parse(&json, prefs, (size_t)length) &&
                 !settings_boolean(&json, 0, "WantRunning", &running) &&
                 running && !exit_address(&json, selected, sizeof(selected)) &&
                 !strcmp(selected, ip);
  explicit_bzero(prefs, sizeof(prefs));
  return matches;
}

int tailscale_home_route(char *output, size_t capacity) {
  char prefs[4096], subnet[64];
  int length = configured_prefs(prefs, sizeof(prefs));
  if (length < 0)
    return errno == ENOENT ? 0 : -1;
  struct json json;
  bool running = false;
  int result = -1;
  if (json_parse(&json, prefs, (size_t)length) ||
      settings_boolean(&json, 0, "WantRunning", &running))
    goto done;
  if (!running) {
    result = 0;
    goto done;
  }
  int routes = json_get(&json, 0, "AdvertiseRoutes");
  if (routes < 0 || json.t[routes].type != '[')
    goto done;
  if (!json.t[routes].count) {
    result = 0;
    goto done;
  }
  if (home_subnet(subnet, sizeof(subnet)))
    goto done;
  result = 0;
  for (int route = routes + 1; route < json.t[routes].next;
       route = json.t[route].next) {
    char candidate[64];
    if (json_string(&json, route, candidate, sizeof(candidate)) > 0 &&
        !strcmp(candidate, subnet)) {
      int count = snprintf(output, capacity, "%s", subnet);
      result = count > 0 && (size_t)count < capacity ? 1 : -1;
      break;
    }
  }
done:
  explicit_bzero(prefs, sizeof(prefs));
  return result;
}

int tailscale_advertises_exit(void) {
  char prefs[4096];
  int n = configured_prefs(prefs, sizeof(prefs));
  if (n < 0)
    return errno == ENOENT ? 0 : -1;
  struct json json;
  bool running = false;
  int result = -1;
  if (!json_parse(&json, prefs, (size_t)n) &&
      !settings_boolean(&json, 0, "WantRunning", &running))
    result = running && advertises_route(&json, "0.0.0.0/0") &&
             advertises_route(&json, "::/0");
  explicit_bzero(prefs, sizeof(prefs));
  return result;
}

/* Permit only the daemon's own PeerAPI endpoint. Exit-node DNS is served
 * there, not by opening arbitrary router services to the tailnet. */
int tailscale_peerapi_endpoint(int family, char *address, size_t capacity) {
  char *raw = calloc(1, TS_RESPONSE_MAX);
  if (!raw)
    return -1;
  int n = local_request("GET", "status", NULL, raw, TS_RESPONSE_MAX),
      result = -1;
  struct json status;
  if (n < 0 || json_parse(&status, raw, (size_t)n))
    goto done;
  char backend_state[32];
  if (json_string(&status, json_get(&status, 0, "BackendState"),
                  backend_state, sizeof(backend_state)) > 0) {
    if (!strcmp(backend_state, "NeedsLogin")) {
      result = -2;
      goto done;
    }
    if (!strcmp(backend_state, "NeedsMachineAuth")) {
      result = -3;
      goto done;
    }
  }
  result = 0;
  int self = json_get(&status, 0, "Self"),
      urls = json_get(&status, self, "PeerAPIURL");
  int addresses = json_get(&status, 0, "TailscaleIPs");
  if (urls < 0 || status.t[urls].type != '[' || addresses < 0 ||
      status.t[addresses].type != '[')
    goto done;
  for (int entry = urls + 1; entry < status.t[urls].next;
       entry = status.t[entry].next) {
    char url[160], host[INET6_ADDRSTRLEN], own[INET6_ADDRSTRLEN], *end;
    if (json_string(&status, entry, url, sizeof(url)) < 0 ||
        strncmp(url, "http://", 7))
      continue;
    char *start = url + 7, *separator;
    if (*start == '[') {
      start++;
      separator = strchr(start, ']');
      if (!separator || separator[1] != ':')
        continue;
      end = separator + 2;
    } else {
      separator = strrchr(start, ':');
      if (!separator)
        continue;
      end = separator + 1;
    }
    size_t length = (size_t)(separator - start);
    if (!length || length >= sizeof(host))
      continue;
    memcpy(host, start, length);
    host[length] = 0;
    if (!(family == AF_INET ? settings_ipv4(host)
                            : family == AF_INET6 && settings_ipv6(host)))
      continue;
    char *last;
    errno = 0;
    unsigned long port = strtoul(end, &last, 10);
    if (errno || last == end || (*last && strcmp(last, "/")) || port < 1024 ||
        port > 65535)
      continue;
    for (int item = addresses + 1; item < status.t[addresses].next;
         item = status.t[item].next)
      if (json_string(&status, item, own, sizeof(own)) > 0 &&
          !strcmp(host, own)) {
        if (length >= capacity)
          goto done;
        memcpy(address, host, length + 1);
        result = (int)port;
        goto done;
      }
  }
done:
  explicit_bzero(raw, TS_RESPONSE_MAX);
  free(raw);
  return result;
}

/* Warm the daemon while zone/radio replay runs. The patched WAN monitor keeps
 * control/transport offline until config-restored; forwarding remains disabled.
 * Preferences are still synchronously replayed before that barrier is released.
 */
int tailscale_boot_start(void) {
  char value[32];
  if (!mgmt_boot_restore ||
      read_small(RUNTIME "/boot-replay", value, sizeof(value)) < 0 ||
      settings_read_file(RUNTIME "/mgmtd/uplink-restored", value, sizeof(value)) != 1 ||
      value[0] != '1' ||
      read_small("/proc/sys/net/ipv4/ip_forward", value, sizeof(value)) < 1 ||
      value[0] != '0') return -1;
  int length = read_small("/proc/sys/net/ipv6/conf/all/forwarding", value, sizeof(value));
  if ((length >= 0 && (length < 1 || value[0] != '0')) ||
      (length < 0 && errno != ENOENT)) return -1;
  bool previous = mgmt_boot_restore;
  mgmt_boot_restore = false;
  int result = platform_service("tailscaled", true);
  mgmt_boot_restore = previous;
  return result;
}

int tailscale_boot_restore(void) {
  char preferences[4096], output[4096];
  int length = settings_read_file(TS_PREFS_CACHE, preferences, sizeof(preferences));
  if (length < 0) {
    if (errno != ENOENT) return -1;
    /* Identity keys survive independently. Unconfirmed routing preferences
     * must never become authoritative merely because tailscaled saved state.
     */
    strcpy(preferences,
      "{\"WantRunning\":true,\"WantRunningSet\":true,"
      "\"RouteAll\":false,\"RouteAllSet\":true,"
      "\"ExitNodeIP\":\"\",\"ExitNodeIPSet\":true,"
      "\"ExitNodeID\":\"\",\"ExitNodeIDSet\":true,"
      "\"AdvertiseRoutes\":[],\"AdvertiseRoutesSet\":true,"
      "\"NetfilterMode\":0,\"NetfilterModeSet\":true,"
      "\"CorpDNS\":false,\"CorpDNSSet\":true,"
      "\"RunSSH\":false,\"RunSSHSet\":true}");
  }
  bool previous = mgmt_boot_restore;
  mgmt_boot_restore = false;
  int started = platform_service("tailscaled", true);
  mgmt_boot_restore = previous;
  if (started) return -1;
  uint64_t deadline = boottime_ms() + 10000;
  int result = -1;
  do {
    if (local_request("PATCH", "prefs", preferences, output, sizeof(output)) >= 0) {
      result = 0;
      break;
    }
    usleep(100000);
  } while (boottime_ms() < deadline);
  explicit_bzero(preferences, sizeof(preferences));
  explicit_bzero(output, sizeof(output));
  return result;
}

/* One local event after policy replay; does not change persistent preferences. */
int tailscale_boot_network_ready(void) {
  char path[768], output[256];
  struct stat st;
  path_name(path, sizeof(path), TS_SOCKET);
  if (lstat(path, &st)) return errno == ENOENT ? 0 : -1;
  return local_request("POST", "network-change", NULL, output, sizeof(output)) < 0 ? -1 : 0;
}
