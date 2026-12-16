/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "wireless.h"
#include "platform.h"
#include "policy.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/magic.h>
#include <net/if.h>

#include <linux/wireless.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define WIRELESS_STATE RUNTIME "/mgmtd/wireless"
#define CONF_MAX 16384
static const char *const zones[] = {"home", "iot", "guest"};
static const char *const bridges[] = {"br0", "br-iot", "br-guest"};
static const char *const root_interfaces[] = {"wlan1", "wlan0"};
static const char *const bss_interfaces[3][2] = {{"wlan1", "wlan0"},
                                                 {"wlan1-vap0", "wlan0-iot"},
                                                 {"wlan1-vap1", "wlan0-guest"}};
static const char *const bss_services[3][2] = {
    {"hostapd-2g", "hostapd"},
    {"hostapd-iot2", "hostapd-iot5"},
    {"hostapd-guest2", "hostapd-guest5"}};

struct wifi_config {
  bool enabled, band[2], isolate;
  char ssid[2][33], security[8], password[64];
  bool password_configured;
};
struct radio_config {
  bool enabled;
  int feature[5];
  bool twt_responder;
  unsigned tx_chains, rx_chains;
  unsigned width, operating_width, operating_channel, center;
  int secondary;
  char channel[8], power[12];
  unsigned percentage;
  bool status_available,running;
  char bssid[18],country[3];
  long observed[8];
};
struct zone_config {
  unsigned vlan, prefix;
  char subnet[32], gateway[INET_ADDRSTRLEN], first[INET_ADDRSTRLEN],
      last[INET_ADDRSTRLEN];
};
static int load_wifi(unsigned zone, struct wifi_config *value);
static int existing_state(const char *, const char *, char *, size_t);

static int zone_index(const char *target) {
  for (unsigned i = 0; i < 3; i++)
    if (!strcmp(target, zones[i]))
      return (int)i;
  return -1;
}
static int band_index(const char *target) {
  return !strcmp(target, "r24") ? 0 : !strcmp(target, "r5") ? 1 : -1;
}
static int state_directory(void) {
  int parent = fixed_open(RUNTIME "/mgmtd", O_RDONLY | O_DIRECTORY, 0);
  struct stat st;
  struct statfs fs;
  if (parent < 0 || fstat(parent, &st) ||
      st.st_uid != (mgmt_test ? geteuid() : 0) || fstatfs(parent, &fs) ||
      (!mgmt_test && (unsigned long)fs.f_type != TMPFS_MAGIC &&
       (unsigned long)fs.f_type != RAMFS_MAGIC)) {
    close_fd(&parent);
    return -1;
  }
  int rc = mkdirat(parent, "wireless", 0700);
  close_fd(&parent);
  if (rc && errno != EEXIST)
    return -1;
  int fd = fixed_open(WIRELESS_STATE, O_RDONLY | O_DIRECTORY, 0);
  rc = fd < 0 || fstat(fd, &st) || !S_ISDIR(st.st_mode) ||
               st.st_uid != (mgmt_test ? geteuid() : 0) || (st.st_mode & 0077)
           ? -1
           : 0;
  close_fd(&fd);
  return rc;
}
static void config_path(unsigned zone, unsigned band, char *out,
                        size_t capacity) {
  if (!zone)
    snprintf(out, capacity, "/etc/%s",
             band ? "hostapd.conf" : "hostapd-2g.conf");
  else
    snprintf(out, capacity, "/etc/hostapd-%s%u.conf", zones[zone],
             band ? 5 : 2);
}
static void state_path(const char *kind, const char *target, char *out,
                       size_t capacity) {
  snprintf(out, capacity, WIRELESS_STATE "/%s-%s.json", kind, target);
}
static int config_value(const char *text, const char *key, char *output,
                        size_t capacity) {
  size_t key_size = strlen(key);
  for (const char *line = text; *line;) {
    const char *end = strchr(line, '\n');
    size_t length = end ? (size_t)(end - line) : strlen(line);
    if (length > key_size && !memcmp(line, key, key_size) &&
        line[key_size] == '=') {
      size_t size = length - key_size - 1;
      if (size >= capacity)
        return -1;
      memcpy(output, line + key_size + 1, size);
      output[size] = 0;
      return (int)size;
    }
    if (!end)
      break;
    line = end + 1;
  }
  output[0] = 0;
  return 0;
}
static int config_ssid(const char *text, char output[33]) {
  char value[65];
  int n = config_value(text, "ssid2", value, sizeof(value));
  if (n > 0) {
    if (n > 64 || n % 2 ||
        hex_decode(value, (size_t)n / 2, (unsigned char *)output))
      return -1;
    output[n / 2] = 0;
    return (int)strlen(output);
  }
  return config_value(text, "ssid", output, 33);
}
static bool valid_ssid(const char *value) {
  size_t n = strlen(value);
  if (!n || n > 32)
    return false;
  for (size_t i = 0; i < n; i++)
    if ((unsigned char)value[i] < 32 || (unsigned char)value[i] == 127)
      return false;
  return true;
}
static bool valid_password(const char *value) {
  size_t n = strlen(value);
  if (n < 8 || n > 63)
    return false;
  for (size_t i = 0; i < n; i++)
    if ((unsigned char)value[i] < 32 || (unsigned char)value[i] > 126)
      return false;
  return true;
}
static int execute(const char *const argv[]) {
  char output[2048];
  return platform_run(argv, NULL, 0, output, sizeof(output), 2000) < 0 ? -1 : 0;
}
static int service(const char *name, bool enabled) {
  return platform_service(name, enabled);
}
static int link_up(const char *name, bool up) {
  const char *const argv[] = {"/usr/sbin/ip-full", "link", "set", "dev", name,
                              up ? "up" : "down",  NULL};
  return execute(argv);
}
static int ap_status(const char *interface, char *output, size_t capacity) {
  struct sockaddr_un local = {.sun_family = AF_UNIX},
                     peer = {.sun_family = AF_UNIX};
  char path[768], fixed[128];
  struct stat st;
  static uint64_t sequence;
  snprintf(fixed, sizeof(fixed), WIRELESS_STATE "/ctl-%ld-%llu", (long)getpid(),
           (unsigned long long)++sequence);
  path_name(path, sizeof(path), fixed);
  if (strlen(path) >= sizeof(local.sun_path))
    return -1;
  strcpy(local.sun_path, path);
  snprintf(fixed, sizeof(fixed), "/var/run/hostapd/%s", interface);
  path_name(path, sizeof(path), fixed);
  if (strlen(path) >= sizeof(peer.sun_path) || lstat(path, &st) ||
      !S_ISSOCK(st.st_mode) || st.st_uid != (mgmt_test ? geteuid() : 0))
    return -1;
  strcpy(peer.sun_path, path);
  int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0),
      result = -1;
  if (fd < 0)
    return -1;
  if (!bind(fd, (void *)&local, sizeof(local)) &&
      !connect(fd, (void *)&peer, sizeof(peer)) &&
      send(fd, "STATUS", 6, MSG_NOSIGNAL) == 6) {
    struct pollfd poller = {.fd = fd, .events = POLLIN};
    if (poll(&poller, 1, 500) > 0) {
      ssize_t n = recv(fd, output, capacity - 1, MSG_DONTWAIT);
      if (n > 0) {
        output[n] = 0;
        result = (int)n;
      }
    }
  }
  close_fd(&fd);
  unlink(local.sun_path);
  return result;
}
static bool status_ssid(const char *status, const char *ssid) {
  char escaped[129], *out = escaped;
  for (const unsigned char *p = (const unsigned char *)ssid; *p; p++) {
    if (*p == '"' || *p == '\\') {
      *out++ = '\\';
      *out++ = (char)*p;
    } else if (*p >= 32 && *p <= 126)
      *out++ = (char)*p;
    else {
      snprintf(out, 5, "\\x%02x", *p);
      out += 4;
    }
  }
  *out = 0;
  char expected[160];
  snprintf(expected, sizeof(expected), "\nssid[0]=%s\n", escaped);
  return strstr(status, expected) != NULL;
}
static int check_bsses(int only_band, const char *directory) {
  if (mgmt_boot_restore) return 0;
#ifdef MGMT_TEST
  if (mgmt_test) {
    char marker[8];
    if (read_small(RUNTIME "/wifi-real-control", marker, sizeof(marker)) <= 0)
      return 0;
  }
#endif
  /* Country synchronization can take five seconds, followed by the HT40
   * coexistence scan. The supervisor still enforces the apply deadline. */
  uint64_t deadline = boottime_ms() + 20000;
  const char *reason = "radio_ap_not_ready";
  char channel_reason[64];
  do {
    bool ready = true;
    for (unsigned zone = 0; zone < 3; zone++) {
      struct wifi_config wifi;
      if (load_wifi(zone, &wifi)) {
        ready = false;
        reason = "radio_wifi_config_read_failed";
        continue;
      }
      for (unsigned band = 0; band < 2; band++)
        if (only_band < 0 || band == (unsigned)only_band) {
          bool radio_enabled = true;
          char state[512];
          struct json j = {0};
          if (existing_state("radio", band ? "r5" : "r24", state,
                             sizeof(state)) > 0 &&
              !json_parse(&j, state, strlen(state)) &&
              settings_boolean(&j, 0, "enabled", &radio_enabled)) {
            ready = false;
            reason = "radio_state_read_failed";
          }
          bool enabled = wifi.enabled && wifi.band[band] && radio_enabled;
          char status[4096];
          int n = ap_status(bss_interfaces[zone][band], status, sizeof(status));
          bool running = n > 0 && !strncmp(status, "state=ENABLED\n", 14);
          if (enabled && !running) {
            ready = false;
            reason = n <= 0 ? "radio_status_unavailable" : "radio_ap_not_enabled";
          } else if (enabled && !status_ssid(status, wifi.ssid[band])) {
            ready = false;
            reason = "radio_ssid_mismatch";
          }
          if (enabled && running && j.count && radio_enabled) {
            char channel[8], observed[16];
            if (settings_string(&j, 0, "channel", channel, sizeof(channel),
                                true) > 0 &&
                strcmp(channel, "auto") &&
                config_value(status, "channel", observed, sizeof(observed)) >
                    0 &&
                strcmp(channel, observed)) {
              ready = false;
              snprintf(channel_reason, sizeof(channel_reason),
                       "radio_channel_mismatch_%u_%u",
                       (unsigned)strtoul(channel, NULL, 10),
                       (unsigned)strtoul(observed, NULL, 10));
              reason = channel_reason;
            }
          }
          if (!enabled) {
            if (running) {
              ready = false;
              reason = "radio_disabled_bss_running";
            }
            char flags_path[128], flags[32];
            snprintf(flags_path, sizeof(flags_path), "/sys/class/net/%s/flags",
                     bss_interfaces[zone][band]);
            if (read_small(flags_path, flags, sizeof(flags)) > 0 &&
                (strtoul(flags, NULL, 0) & IFF_UP)) {
              ready = false;
              reason = "radio_disabled_vap_up";
            }
            char path[96], up[64];
            snprintf(path, sizeof(path), "/run/service/%s",
                     bss_services[zone][band]);
            const char *const argv[] = {"/bin/s6-svstat", "-o", "up", path,
                                        NULL};
            if (platform_run(argv, NULL, 0, up, sizeof(up), 500) < 0 ||
                strncmp(up, "false", 5)) {
              ready = false;
              reason = "radio_disabled_service_running";
            }
          }
        }
      explicit_bzero(&wifi, sizeof(wifi));
    }
    if (ready)
      return 0;
    struct timespec pause = {.tv_nsec = 100000000};
    nanosleep(&pause, NULL);
  } while (boottime_ms() < deadline);
  (void)settings_put(directory, "adapter-failure", reason, strlen(reason), 0600);
  safe_log("configd", reason, 503, 0);
  return -1;
}
static int existing_state(const char *kind, const char *target, char *text,
                          size_t capacity) {
  char path[128];
  state_path(kind, target, path, sizeof(path));
  return settings_read_file(path, text, capacity);
}
static int load_wifi(unsigned zone, struct wifi_config *value) {
  memset(value, 0, sizeof(*value));
  strcpy(value->security, "wpa3");
  char state[2048];
  struct json j;
  if (existing_state("wifi", zones[zone], state, sizeof(state)) > 0 &&
      !json_parse(&j, state, strlen(state))) {
    (void)settings_boolean(&j, 0, "enabled", &value->enabled);
    (void)settings_boolean(&j, 0, "band2", &value->band[0]);
    (void)settings_boolean(&j, 0, "band5", &value->band[1]);
    (void)settings_boolean(&j, 0, "clientIsolation", &value->isolate);
  } else if (!zone)
    value->enabled = value->band[0] = value->band[1] = true;
  bool any = false;
  for (unsigned band = 0; band < 2; band++) {
    char path[128], text[CONF_MAX], security[96], secret[128];
    config_path(zone, band, path, sizeof(path));
    if (settings_read_file(path, text, sizeof(text)) <= 0)
      continue;
    any = true;
    if (config_ssid(text, value->ssid[band]) < 0) {
      explicit_bzero(text, sizeof(text));
      return -1;
    }
    if (config_value(text, "wpa_key_mgmt", security, sizeof(security)) > 0)
      strcpy(value->security,
             strstr(security, "SAE")
                 ? (strstr(security, "WPA-PSK") ? "mixed" : "wpa3")
                 : "wpa2");
    if (config_value(text, "wpa_passphrase", secret, sizeof(secret)) > 0 ||
        config_value(text, "sae_password", secret, sizeof(secret)) > 0) {
      if (valid_password(secret)) {
        strcpy(value->password, secret);
        value->password_configured = true;
      }
    } else if (config_value(text, "wpa_psk", secret, sizeof(secret)) > 0)
      value->password_configured = true;
    explicit_bzero(secret, sizeof(secret));
    explicit_bzero(text, sizeof(text));
  }
  return !any && !zone ? -1 : 0;
}
static int wifi_json(const struct wifi_config *value, char *output,
                     size_t capacity) {
  struct buffer b;
  buffer_init(&b, output, capacity);
  buffer_printf(&b, "{\"enabled\":%s,\"band2\":%s,\"band5\":%s,\"ssid2\":",
                value->enabled ? "true" : "false",
                value->band[0] ? "true" : "false",
                value->band[1] ? "true" : "false");
  buffer_string(&b, value->ssid[0]);
  buffer_printf(&b, ",\"ssid5\":");
  buffer_string(&b, value->ssid[1]);
  buffer_printf(&b, ",\"security\":");
  buffer_string(&b, value->security);
  buffer_printf(&b, ",\"clientIsolation\":%s,\"passConfigured\":%s}",
                value->isolate ? "true" : "false",
                value->password_configured ? "true" : "false");
  return b.failed ? -1 : (int)b.used;
}
static int wifi_read(const char *target, char *output, size_t capacity) {
  int zone = zone_index(target);
  struct wifi_config value;
  if (zone < 0 || load_wifi((unsigned)zone, &value))
    return -1;
  int n = wifi_json(&value, output, capacity);
  explicit_bzero(&value, sizeof(value));
  return n;
}

static bool replaced_key(const char *line, size_t length) {
  const char *const keys[] = {
      "interface=", "bridge=",       "ssid=",       "ssid2=",
      "wpa=",       "wpa_key_mgmt=", "ieee80211w=", "wpa_passphrase=",
      "wpa_psk=",   "sae_password=", "ap_isolate="};
  for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
    if (length >= strlen(keys[i]) && !memcmp(line, keys[i], strlen(keys[i])))
      return true;
  return false;
}
static int make_bss(const char *source, unsigned zone, unsigned band,
                    const struct wifi_config *value, bool existing,
                    char *output, size_t capacity) {
  struct buffer b;
  buffer_init(&b, output, capacity);
  for (const char *line = source; *line;) {
    const char *end = strchr(line, '\n');
    size_t n = end ? (size_t)(end - line) : strlen(line);
    if (n >= 4 && !memcmp(line, "bss=", 4))
      return -1;
    if (!replaced_key(line, n))
      buffer_printf(&b, "%.*s\n", (int)n, line);
    if (!end)
      break;
    line = end + 1;
  }
  char hex[65];
  hex_encode((const unsigned char *)value->ssid[band],
             strlen(value->ssid[band]), hex);
  buffer_printf(&b,
                "interface=%s\nbridge=%s\nssid2=%s\nwpa=2\nwpa_key_mgmt=%"
                "s\nieee80211w=%u\nap_isolate=%u\n",
                bss_interfaces[zone][band], bridges[zone], hex,
                !strcmp(value->security, "mixed")  ? "WPA-PSK SAE"
                : !strcmp(value->security, "wpa3") ? "SAE"
                                                   : "WPA-PSK",
                !strcmp(value->security, "wpa3") ? 2 : 1,
                value->isolate ? 1 : 0);
  if (*value->password)
    buffer_printf(&b, "wpa_passphrase=%s\n", value->password);
  else if (existing) {
    char key[128];
    if (config_value(source, "wpa_psk", key, sizeof(key)) > 0)
      buffer_printf(&b, "wpa_psk=%s\n", key);
    explicit_bzero(key, sizeof(key));
  }
  return b.failed ? -1 : (int)b.used;
}

static int wifi_prepare(const struct json *j, int params, const char *target,
                        const char *directory) {
  const char *const keys[] = {"enabled",         "band2",      "band5",
                              "ssid2",           "ssid5",      "security",
                              "clientIsolation", "newPassword"};
  const char *const choices[] = {"wpa2", "wpa3", "mixed"};
  int zone = zone_index(target);
  struct wifi_config value, previous;
  if (zone < 0 || state_directory() || load_wifi((unsigned)zone, &previous) ||
      json_keys(j, params, keys,
                json_get(j, params, "newPassword") >= 0 ? 8 : 7))
    return -1;
  memset(&value, 0, sizeof(value));
  if (settings_boolean(j, params, "enabled", &value.enabled) ||
      settings_boolean(j, params, "band2", &value.band[0]) ||
      settings_boolean(j, params, "band5", &value.band[1]) ||
      settings_boolean(j, params, "clientIsolation", &value.isolate) ||
      settings_string(j, params, "ssid2", value.ssid[0], 33, true) < 0 ||
      settings_string(j, params, "ssid5", value.ssid[1], 33, true) < 0 ||
      settings_string(j, params, "security", value.security,
                      sizeof(value.security), true) < 0 ||
      settings_string(j, params, "newPassword", value.password,
                      sizeof(value.password), false) < 0 ||
      !valid_ssid(value.ssid[0]) || !valid_ssid(value.ssid[1]) ||
      !settings_enum(value.security, choices, 3))
    goto failed;
  if (*value.password && !valid_password(value.password))
    goto failed;
  if (!*value.password)
    strcpy(value.password, previous.password);
  value.password_configured = *value.password || previous.password_configured;
  if (value.enabled && (!value.band[0] && !value.band[1]))
    goto failed;
  if (value.enabled && !value.password_configured)
    goto failed;
  if (value.enabled && strcmp(value.security, "wpa2") && !*value.password)
    goto failed;
  if (zone && value.enabled) {
    char gateway[INET_ADDRSTRLEN];
    unsigned prefix;
    if (wireless_zone_network(target, gateway, sizeof(gateway), &prefix))
      goto failed;
    /* IoT and Guest have mandatory intra-BSS client isolation. */
    value.isolate = true;
  }
  char path[128], name[32], source[CONF_MAX], candidate[CONF_MAX];
  state_path("wifi", target, path, sizeof(path));
  if (settings_snapshot_file(directory, "wifi-state", path))
    goto failed;
  unsigned changed = 0;
  for (unsigned band = 0; band < 2; band++) {
    config_path((unsigned)zone, band, path, sizeof(path));
    snprintf(name, sizeof(name), "wifi-old%u", band);
    if (settings_snapshot_file(directory, name, path))
      goto failed;
    bool existing = settings_read_file(path, source, sizeof(source)) > 0;
    if (!existing) {
      config_path(0, band, path, sizeof(path));
      if (settings_read_file(path, source, sizeof(source)) <= 0)
        goto failed;
    }
    if (!*value.password && existing &&
        strcmp(previous.ssid[band], value.ssid[band]))
      goto failed;
    if (previous.enabled != value.enabled ||
        previous.band[band] != value.band[band] ||
        strcmp(previous.ssid[band], value.ssid[band]) ||
        strcmp(previous.security, value.security) ||
        strcmp(previous.password, value.password) ||
        previous.isolate != value.isolate)
      changed |= 1u << band;
    int n = make_bss(source, (unsigned)zone, band, &value, existing, candidate,
                     sizeof(candidate));
    snprintf(name, sizeof(name), "wifi-new%u", band);
    if (n <= 0 || settings_put(directory, name, candidate, (size_t)n, 0600))
      goto failed;
  }
  char state[2048];
  char mask[8];
  int mask_size = snprintf(mask, sizeof(mask), "%u", changed);
  if (settings_put(directory, "wifi-mask", mask, (size_t)mask_size, 0600))
    goto failed;
  int n = wifi_json(&value, state, sizeof(state));
  if (n < 0 ||
      settings_put(directory, "wifi-new-state", state, (size_t)n, 0600))
    goto failed;
  n = wifi_json(&previous, state, sizeof(state));
  if (n < 0 ||
      settings_put(directory, "wifi-old-state", state, (size_t)n, 0600))
    goto failed;
  explicit_bzero(source, sizeof(source));
  explicit_bzero(candidate, sizeof(candidate));
  explicit_bzero(&value, sizeof(value));
  explicit_bzero(&previous, sizeof(previous));
  return 0;
failed:
  explicit_bzero(&value, sizeof(value));
  explicit_bzero(&previous, sizeof(previous));
  return -1;
}

static int desired_wifi(const char *directory, bool rollback,
                        struct wifi_config *value) {
  char state[2048];
  struct json j;
  if (settings_get(directory, rollback ? "wifi-old-state" : "wifi-new-state",
                   state, sizeof(state)) <= 0 ||
      json_parse(&j, state, strlen(state)))
    return -1;
  memset(value, 0, sizeof(*value));
  return settings_boolean(&j, 0, "enabled", &value->enabled) ||
         settings_boolean(&j, 0, "band2", &value->band[0]) ||
         settings_boolean(&j, 0, "band5", &value->band[1]) ||
         settings_boolean(&j, 0, "clientIsolation", &value->isolate);
}
static int ensure_virtual(unsigned zone, unsigned band) {
  if (!zone)
    return 0;
  if (!band) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
      return -1;
    char value[] = "vap_enable=1";
    struct iwreq request = {0};
    strcpy(request.ifr_name, "wlan1");
    request.u.data.pointer = value;
    request.u.data.length = sizeof(value);
    int result = mgmt_test ? 0 : ioctl(fd, SIOCDEVPRIVATE + 1, &request);
    close_fd(&fd);
    if (result)
      return -1;
  }
  if (!if_nametoindex(bss_interfaces[zone][band])) {
    const char *const create[] = {
        "/usr/sbin/iw", "dev",  root_interfaces[band],
        "interface",    "add",  bss_interfaces[zone][band],
        "type",         "__ap", NULL};
    if (execute(create))
      return -1;
  }
  char source[64], path[96];
  snprintf(path, sizeof(path), "/sys/class/net/%s/address",
           root_interfaces[band]);
  if (read_small(path, source, sizeof(source)) <= 0) {
    if (mgmt_test)
      return 0;
    return -1;
  }
  unsigned octets[6];
  if (sscanf(source, "%x:%x:%x:%x:%x:%x", &octets[0], &octets[1], &octets[2],
             &octets[3], &octets[4], &octets[5]) != 6)
    return -1;
  octets[0] = (octets[0] | 2u) & 254u;
  octets[5] = (octets[5] + zone * 4u) & 255u;
  char mac[18];
  snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", octets[0],
           octets[1], octets[2], octets[3], octets[4], octets[5]);
  /* Wi-Fi replay can revisit a VAP just created during radio replay.
   * Preserve it only when its address matches the derived BSSID. The
   * caller still verifies the bridge and client isolation. */
  if (mgmt_boot_restore) {
    snprintf(path, sizeof(path), "/sys/class/net/%s/address", bss_interfaces[zone][band]);
    char actual[64];
    if (read_small(path, actual, sizeof(actual)) > 0) {
      actual[strcspn(actual, "\r\n")] = 0;
      if (!strcasecmp(mac, actual)) return 0;
    }
  }
  if (link_up(bss_interfaces[zone][band], false)) return -1;
  const char *const set[] = {
      "/usr/sbin/ip-full",        "link",    "set", "dev",
      bss_interfaces[zone][band], "address", mac,   NULL};
  return execute(set);
}
static int bss_bridge(unsigned zone, unsigned band, bool isolate) {
  if (zone >= 3 || band >= 2)
    return -1;
  char master_path[160], resolved[768], current[256];
  snprintf(master_path, sizeof(master_path), "/sys/class/net/%s/master",
           bss_interfaces[zone][band]);
  path_name(resolved, sizeof(resolved), master_path);
  ssize_t length = readlink(resolved, current, sizeof(current) - 1);
  bool attached = false;
  if (length >= 0) {
    current[length] = 0;
    char *old = strrchr(current, '/');
    if (!old || !old[1])
      return -1;
    if (!strcmp(old + 1, bridges[zone]))
      attached = true;
    else {
      const char *const detach[] = {"/usr/sbin/brctl", "delif", old + 1,
                                    bss_interfaces[zone][band], NULL};
      if (execute(detach))
        return -1;
    }
  } else if (errno != ENOENT)
    return -1;
  if (!attached) {
    /* Stopping hostapd can restore station mode, which cfg80211 marks
     * IFF_DONT_BRIDGE. Select AP mode while down before bridge attachment. */
    const char *const down[] = {
        "/usr/sbin/ip-full",        "link", "set", "dev",
        bss_interfaces[zone][band], "down", NULL};
    const char *const ap[] = {
        "/usr/sbin/iw", "dev", bss_interfaces[zone][band], "set", "type",
        "__ap",         NULL};
    if (execute(down) || execute(ap))
      return -1;
    const char *const attach[] = {"/usr/sbin/brctl", "addif", bridges[zone],
                                  bss_interfaces[zone][band], NULL};
    if (execute(attach))
      return -1;
  }
  char path[160];
#ifdef MGMT_TEST
  if (mgmt_test) {
    snprintf(path, sizeof(path), WIRELESS_STATE "/isolation-%s",
             bss_interfaces[zone][band]);
    return platform_write(path, isolate ? "1" : "0", 1, 0600);
  }
#endif
  snprintf(path, sizeof(path), "/sys/class/net/%s/brport/isolated",
           bss_interfaces[zone][band]);
  int fd = fixed_open(path, O_WRONLY, 0);
  if (fd < 0)
    return -1;
  int result = full_write(fd, isolate ? "1\n" : "0\n", 2);
  close_fd(&fd);
  char actual[16];
  return result || read_small(path, actual, sizeof(actual)) < 1 ||
                 actual[0] != (isolate ? '1' : '0')
             ? -1
             : 0;
}
static int wifi_apply(const char *target, const char *directory,
                      bool rollback) {
  int zone = zone_index(target);
  struct wifi_config value;
  if (zone < 0 || desired_wifi(directory, rollback, &value))
    return -1;
  if (mgmt_boot_restore && load_wifi((unsigned)zone, &value)) return -1;
  int result = 0;
  char mask_text[8];
  if (settings_get(directory, "wifi-mask", mask_text, sizeof(mask_text)) <= 0)
    return -1;
  unsigned mask = (unsigned)strtoul(mask_text, NULL, 10);
  if (mask > 3)
    return -1;
  for (unsigned band = 0; band < 2; band++)
    if ((mask & (1u << band)) && service(bss_services[zone][band], false))
      result = -1;
  for (unsigned band = 0; band < 2; band++) {
    if (!(mask & (1u << band)))
      continue;
    char path[128], name[32];
    config_path((unsigned)zone, band, path, sizeof(path));
    snprintf(name, sizeof(name), rollback ? "wifi-old%u" : "wifi-new%u", band);
    int rc = mgmt_boot_restore ? 0 : rollback ? settings_restore_file(directory, name, path)
                      : settings_install(directory, name, path, 0600);
    if (rc)
      result = -1;
  }
  char path[128];
  state_path("wifi", target, path, sizeof(path));
  if (rollback) {
    if (settings_restore_file(directory, "wifi-state", path))
      result = -1;
  } else if (settings_install(directory, "wifi-new-state", path, 0600))
    result = -1;
  if (result && !rollback)
    return -1;
  for (unsigned band = 0; band < 2; band++)
    if ((mask & (1u << band)) && value.enabled && value.band[band]) {
      if (zone && ensure_virtual((unsigned)zone, band)) {
        result = -1;
        continue;
      }
      if (bss_bridge((unsigned)zone, band, value.isolate) ||
          link_up(bss_interfaces[zone][band], true) ||
          service(bss_services[zone][band], true))
        result = -1;
    } else if ((mask & (1u << band)) &&
               (mgmt_test || if_nametoindex(bss_interfaces[zone][band])) &&
               link_up(bss_interfaces[zone][band], false))
      result = -1;
  if (check_bsses(-1, directory))
    result = -1;
  return result;
}

static int radio_read(const char *target, char *output, size_t capacity);
static int radio_prepare(const struct json *, int, const char *, const char *);
static int radio_apply(const char *, const char *, bool);
static int zone_read(const char *, char *, size_t);
static int zone_prepare(const struct json *, int, const char *, const char *);
static int zone_apply(const char *, const char *, bool);

/* One capability source is shared with ACS: the running wiphy, after its
 * regulatory flags and every occupied 20 MHz subchannel have been checked. */
struct channel_option {
  unsigned channel, mask, center[3];
  int secondary[3];
};
struct radio_channels {
  struct channel_option option[64];
  unsigned count;
  bool live;
};
static int channel_number(const char *text, unsigned *number) {
  if (!text || !*text || *text == '0') return -1;
  for (const char *p = text; *p; p++)
    if (*p < '0' || *p > '9') return -1;
  char *end;
  errno = 0;
  unsigned long n = strtoul(text, &end, 10);
  if (errno || *end || n > 196 || !n) return -1;
  *number = (unsigned)n;
  return 0;
}
static int channel_rows(struct radio_channels *caps, unsigned band,
                        unsigned width, const char *rows) {
  unsigned slot = width == 80 ? 2 : width == 40 ? 1 : 0;
  while (*rows) {
    unsigned channel, frequency, center;
    int secondary, consumed = 0;
    if (sscanf(rows, "%u %u %u %d%n", &channel, &frequency, &center,
               &secondary, &consumed) != 4 || consumed <= 0 ||
        (rows[consumed] && rows[consumed] != '\n') ||
        secondary < -1 || secondary > 1 ||
        (!band && (channel < 1 || channel > 13 ||
                   frequency != 2407 + channel * 5)) ||
        (band && !((channel >= 36 && channel <= 48 && !(channel % 4)) ||
                   (channel >= 149 && channel <= 177 && channel % 4 == 1))) ||
        (band && frequency != 5000 + channel * 5) ||
        (width == 20 && (center != frequency || secondary)) ||
        (width != 20 && !secondary) ||
        (width == 40 && center != (unsigned)((int)frequency + secondary * 10)) ||
        (width == 80 && (center < frequency ? frequency - center : center - frequency) != 10 &&
                        (center < frequency ? frequency - center : center - frequency) != 30))
      return -1;
    unsigned i;
    for (i = 0; i < caps->count && caps->option[i].channel != channel; i++);
    if (i == caps->count) {
      if (i == 64) return -1;
      caps->option[i].channel = channel;
      caps->count++;
    }
    caps->option[i].mask |= 1u << slot;
    caps->option[i].center[slot] = center;
    caps->option[i].secondary[slot] = secondary;
    rows += consumed;
    if (*rows == '\n') rows++;
  }
  return 0;
}
static void radio_features(unsigned band, struct radio_config *value, const char *text);
static int discover_channels(unsigned band, struct radio_channels *caps,
                             struct radio_config *value) {
  char info[2048], phy[24], rows[4096];
  char *text = malloc(32768);
  unsigned index;
  const char *const device[] = {"/usr/sbin/iw", "dev", root_interfaces[band], "info", NULL};
  memset(caps, 0, sizeof(*caps));
  if (!text) return -1;
  int count = platform_run(device, NULL, 0, info, sizeof(info), 1500);
  char *wiphy = count > 0 ? strstr(info, "wiphy ") : NULL;
  int used = 0;
  if (!wiphy || sscanf(wiphy, "wiphy %u%n", &index, &used) != 1 || index > 255 ||
      (wiphy[used] && wiphy[used] != '\n' && wiphy[used] != '\r')) goto fail;
  snprintf(phy, sizeof(phy), "phy%u", index);
  const char *const query[] = {"/usr/sbin/iw", "phy", phy, "info", NULL};
  count = platform_run(query, NULL, 0, text, 32768, 1500);
  if (count <= 0 || count >= 32767) goto fail;
  /* A single PHY snapshot supplies both the channel table and the controls. */
  radio_features(band, value, text);
  for (unsigned slot = 0; slot < (band ? 3u : 2u); slot++) {
    const char *width = slot == 2 ? "width=80" : slot == 1 ? "width=40" : "width=20";
    const char *const parse[] = {"/bin/busybox", "awk", "-v", "mode=channels",
      "-v", band ? "band=5" : "band=2", "-v", width, "-f",
      "/usr/libexec/wifi-acs.awk", NULL};
    int n = platform_run(parse, text, (size_t)count, rows, sizeof(rows), 1500);
    if (n < 0 || n >= (int)sizeof(rows) - 1 ||
        channel_rows(caps, band, slot == 2 ? 80 : slot == 1 ? 40 : 20, rows)) goto fail;
  }
  free(text);
  if (!caps->count) return -1;
  caps->live = true;
  return 0;
fail:
  free(text);
  memset(caps, 0, sizeof(*caps));
  return -1;
}
static void current_channels(unsigned band, const struct radio_config *value,
                             struct radio_channels *caps) {
  unsigned channel;
  memset(caps, 0, sizeof(*caps));
  if (channel_number(value->channel, &channel)) channel = value->operating_channel;
  if (!channel ||
      (!band && channel > 13) ||
      (band && !((channel >= 36 && channel <= 48 && !(channel % 4)) ||
                  (channel >= 149 && channel <= 177 && channel % 4 == 1)))) return;
  caps->count = 1;
  caps->option[0].channel = channel;
  caps->option[0].mask = value->width == 80 ? 4 : value->width == 40 ? 2 : 1;
}
static struct channel_option *find_channel(struct radio_channels *caps, unsigned channel,
                                           unsigned width) {
  unsigned slot = width == 80 ? 2 : width == 40 ? 1 : 0;
  for (unsigned i = 0; i < caps->count; i++)
    if ((!channel || caps->option[i].channel == channel) &&
        (caps->option[i].mask & (1u << slot))) return &caps->option[i];
  return NULL;
}
static const char *const feature_keys[5];
static int radio_json(const struct radio_config *value, char *output,
                      size_t capacity) {
  struct buffer b;
  buffer_init(&b, output, capacity);
  buffer_printf(
      &b, "{\"enabled\":%s,\"channel\":", value->enabled ? "true" : "false");
  buffer_string(&b, value->channel);
  buffer_printf(&b, ",\"width\":%u,\"operatingWidth\":", value->width);
  if (value->operating_width)
    buffer_printf(&b, "%u", value->operating_width);
  else
    buffer_printf(&b, "null");
  buffer_printf(&b, ",\"power\":");
  buffer_string(&b, value->power);
  buffer_printf(&b, ",\"txpowerPercent\":%u,\"powerAvailable\":%s",
                value->percentage, value->percentage ? "true" : "false");
  for (unsigned i=0;i<5;i++) {
    buffer_printf(&b,",\"%s\":",feature_keys[i]);
    if (value->feature[i]>=0) buffer_printf(&b,"%s",value->feature[i] ? "true" : "false"); else buffer_printf(&b,"null");
  }
  buffer_printf(&b,"}");
  return b.failed ? -1 : (int)b.used;
}
/* The G6 cfg80211 TX-power callback returns success without programming power.
 * Both board drivers implement this one-byte RAM MIB. G6 multiplexes its
 * RTL8192-compatible MIB opcode through SIOCDEVPRIVATE+2 and data.flags.
 * No EEPROM, efuse, register or arbitrary MIB operation is exposed here. */
static int radio_percentage(unsigned band, unsigned *percentage, bool set) {
  if (band > 1 || (set && (*percentage < 1 || *percentage > 100)))
    return -1;
#ifdef MGMT_TEST
  if (mgmt_test) {
    char path[160], value[32];
    snprintf(path, sizeof(path), WIRELESS_STATE "/mib-%s", band ? "r5" : "r24");
    if (set) {
      int count = snprintf(value, sizeof(value), "%u", *percentage);
      return platform_write(path, value, (size_t)count, 0600);
    }
    int count = settings_read_file(path, value, sizeof(value));
    if (count < 0 && errno == ENOENT) {
      *percentage = 100;
      return 0;
    }
    if (count <= 0)
      return -1;
    if (!strcmp(value, "unsupported")) {
      errno = EOPNOTSUPP;
      return -1;
    }
    char *end;
    unsigned long result = strtoul(value, &end, 10);
    if (*end || result < 1 || result > 100)
      return -1;
    *percentage = (unsigned)result;
    return 0;
  }
#endif
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return -1;
  struct iwreq request = {0};
  snprintf(request.ifr_name, sizeof(request.ifr_name), "%s",
           root_interfaces[band]);
  unsigned char data[64] = {0};
  if (set)
    snprintf((char *)data, sizeof(data), "powerpercent=%u", *percentage);
  else
    memcpy(data, "powerpercent", sizeof("powerpercent"));
  request.u.data.pointer = data;
  request.u.data.length = (unsigned short)(strlen((char *)data) + 1);
  unsigned operation = SIOCDEVPRIVATE + (set ? 1u : 2u);
  if (band) {
    request.u.data.flags = (unsigned short)operation;
    operation = SIOCDEVPRIVATE + 2u;
  }
  int result = ioctl(fd, operation, &request);
  close_fd(&fd);
  if (result < 0)
    return -1;
  if (!set) {
    if (request.u.data.length != 1 || data[0] < 1 || data[0] > 100)
      return -1;
    *percentage = data[0];
  }
  return 0;
}
/* Each operation addresses a fixed, audited RAM MIB. Unavailable MIBs never
 * turn into an enabled UI value. OFDMA bit 0 is dynamic combined DL/UL; other
 * bits select driver fixed/test modes and are deliberately not exposed. */
static const char *const feature_keys[] = {"suBeamforming","muMimo","ofdma","twt","airtimeFairness"};
static const char *const feature_mibs[] = {"txbf","txbf_mu","ofdma_enable","twt_enable","atm_en"};
static int radio_feature(unsigned band, unsigned feature, unsigned *value, bool set) {
  /* txbfer is a read-only prerequisite here, never an apply target. */
  if (band > 1 || feature > 5 || (set && (feature >= 3 || *value > 1))) return -1;
#ifdef MGMT_TEST
  if (mgmt_test) {
    if (feature == 5) { *value=1; return 0; }
    char path[192], text[16];
    snprintf(path,sizeof(path),WIRELESS_STATE "/feature-%s-%s",band ? "r5" : "r24",feature_keys[feature]);
    if (set) { int n=snprintf(text,sizeof(text),"%u",*value); return platform_write(path,text,(size_t)n,0600); }
    int n=settings_read_file(path,text,sizeof(text));
    if (n != 1 || (text[0] != '0' && text[0] != '1')) return -1;
    *value=(unsigned)(text[0]-'0'); return 0;
  }
#endif
  unsigned char data[64]={0};
  snprintf((char *)data,sizeof(data),set ? "%s=%u" : "%s",feature == 5 ? "txbfer" : feature_mibs[feature],*value);
  struct iwreq request={0};
  snprintf(request.ifr_name,sizeof(request.ifr_name),"%s",root_interfaces[band]);
  request.u.data.pointer=data; request.u.data.length=(unsigned short)(strlen((char *)data)+1);
  unsigned operation=SIOCDEVPRIVATE+(set ? 1u : 2u);
  if (band) { request.u.data.flags=(unsigned short)operation; operation=SIOCDEVPRIVATE+2u; }
  int fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
  if (fd < 0) return -1;
  int result=ioctl(fd,operation,&request); close_fd(&fd);
  if (result < 0) return -1;
  if (!set) {
    unsigned observed=0;
    if (request.u.data.length == 1) observed=data[0];
    else if (request.u.data.length == sizeof(observed)) memcpy(&observed,data,sizeof(observed));
    else return -1;
    if (observed > 1) return -1;
    *value=observed;
  }
  return 0;
}
static void radio_features(unsigned band, struct radio_config *value, const char *text) {
  unsigned tx=0,rx=0;
  const char *antennas=strstr(text,"Available Antennas:");
  if (antennas && sscanf(antennas,"Available Antennas: TX 0x%x RX 0x%x",&tx,&rx)==2 && tx && rx && tx<=15 && rx<=15) {
    value->tx_chains=(unsigned)__builtin_popcount(tx);
    value->rx_chains=(unsigned)__builtin_popcount(rx);
  }
  bool he_ap=false;
  for (const char *he=text; (he=strstr(he,"HE Iftypes:")); he+=11) {
    const char *end=strchr(he,'\n'), *ap=strstr(he,"AP");
    if (!ap || !end || ap>=end) continue;
    he_ap=true;
    const char *next=strstr(end,"HE Iftypes:"), *twt=strstr(end,"TWT Responder");
    value->twt_responder=twt && (!next || twt<next);
    break;
  }
  /* rtw_update_sw_cap() clears the advertised beamformer bits when txbf
   * is off. Using those bits as a prerequisite locks out re-enabling it.
   * Require multiple TX chains, the transmit role and readable boolean MIBs. */
  unsigned role=0, observed=0;
  if (value->tx_chains>=2 && !radio_feature(band,5,&role,false) && role &&
      !radio_feature(band,0,&observed,false)) {
    value->feature[0]=(int)observed;
    if (band && !radio_feature(band,1,&observed,false))
      value->feature[1]=(int)observed;
  }
  if (band && he_ap && !radio_feature(band,2,&observed,false))
    value->feature[2]=(int)observed;
  /* twt_enable gates firmware TX, not AP responder advertisement. */
}
static unsigned radio_width_from_status(const char *status) {
  char field[32];
  if (config_value(status, "state", field, sizeof(field)) <= 0 ||
      strcmp(field, "ENABLED"))
    return 0;
  const char *const keys[] = {"vht_oper_chwidth", "he_oper_chwidth"};
  for (unsigned i = 0; i < 2; i++) {
    if (config_value(status, keys[i], field, sizeof(field)) <= 0)
      continue;
    if (!strcmp(field, "1"))
      return 80;
    if (!strcmp(field, "2"))
      return 160;
    if (strcmp(field, "0"))
      return 0;
  }
  if (config_value(status, "secondary_channel", field, sizeof(field)) <= 0)
    return 0;
  if (!strcmp(field, "0"))
    return 20;
  if (!strcmp(field, "1") || !strcmp(field, "-1"))
    return 40;
  return 0;
}

static void radio_observed_status(const char *status, struct radio_config *v) {
  char value[64];
  if(config_value(status,"state",value,sizeof(value))<=0)return;
  v->status_available=true;v->running=!strcmp(value,"ENABLED");
  if(config_value(status,"bssid[0]",value,sizeof(value))>0&&settings_mac(value))snprintf(v->bssid,sizeof(v->bssid),"%.17s",value);
  if(config_value(status,"country_code",value,sizeof(value))>0&&strlen(value)==2)snprintf(v->country,sizeof(v->country),"%.2s",value);
  const char *const keys[]={"num_sta[0]","freq","beacon_int","dtim_period","ieee80211n","ieee80211ac","ieee80211ax","max_txpower"};
  for(unsigned i=0;i<8;i++){
    if(config_value(status,keys[i],value,sizeof(value))<=0)continue;
    char *end;errno=0;long n=strtol(value,&end,10);
    if(errno||*end||n<0||n>100000)continue;
    v->observed[i]=n;
  }
}
static void radio_observed_json(struct buffer *b,const struct radio_config *v){
  buffer_printf(b,",\"statusAvailable\":%s,\"running\":",v->status_available?"true":"false");
  if(v->status_available)buffer_printf(b,"%s",v->running?"true":"false");else buffer_printf(b,"null");
  buffer_printf(b,",\"bssid\":");if(*v->bssid)buffer_string(b,v->bssid);else buffer_printf(b,"null");
  buffer_printf(b,",\"country\":");if(*v->country)buffer_string(b,v->country);else buffer_printf(b,"null");
  const char *const keys[]={"stations","frequencyMHz","beaconIntervalTU","dtimPeriod","ht","vht","he","regulatoryMaxDbm"};
  for(unsigned i=0;i<8;i++){
    buffer_printf(b,",\"%s\":",keys[i]);
    if(v->status_available&&v->observed[i]>=0)buffer_printf(b,"%ld",v->observed[i]);else buffer_printf(b,"null");
  }
}

static int load_radio(unsigned band, struct radio_config *value, struct radio_channels *caps) {
  memset(value, 0, sizeof(*value));
  value->enabled = true;
  for(unsigned i=0;i<8;i++)value->observed[i]=-1;
  value->width = 20;
  for (unsigned i=0;i<5;i++) value->feature[i]=-1;
  (void)discover_channels(band,caps,value);
  char path[128], text[CONF_MAX], field[64];
  config_path(0, band, path, sizeof(path));
  if (settings_read_file(path, text, sizeof(text)) <= 0)
    return -1;
  if (config_value(text, "channel", value->channel, sizeof(value->channel)) <=
      0) {
    explicit_bzero(text, sizeof(text));
    return -1;
  }
  if (channel_number(value->channel, &value->operating_channel)) value->operating_channel = 0;
  if (!strcmp(value->channel, "0"))
    strcpy(value->channel, "auto");
  if (config_value(text, "ht_capab", field, sizeof(field)) > 0 &&
      (strstr(field, "HT40+") || strstr(field, "HT40-")))
    value->width = 40;
  if (band &&
      config_value(text, "vht_oper_chwidth", field, sizeof(field)) > 0 &&
      !strcmp(field, "1"))
    value->width = 80;
  explicit_bzero(text, sizeof(text));
  char state[512];
  struct json j;
  if (existing_state("radio", band ? "r5" : "r24", state, sizeof(state)) > 0 &&
      !json_parse(&j, state, strlen(state)) &&
      settings_boolean(&j, 0, "enabled", &value->enabled))
    return -1;
  char desired[8];
  if (existing_state("radio", band ? "r5" : "r24", state, sizeof(state)) > 0 &&
      !json_parse(&j, state, strlen(state)) &&
      settings_string(&j, 0, "channel", desired, sizeof(desired), true) >= 0 &&
      !strcmp(desired, "auto")) strcpy(value->channel, "auto");
  char status[4096];
  if(!mgmt_test)value->operating_channel=0;
  if (!mgmt_test &&
      ap_status(root_interfaces[band], status, sizeof(status)) > 0) {
    radio_observed_status(status,value);
    value->operating_width = radio_width_from_status(status);
    if (config_value(status, "channel", field, sizeof(field)) > 0)
      (void)channel_number(field, &value->operating_channel);
  }
  if (radio_percentage(band, &value->percentage, false)) {
    /* Older RTL8192cd builds return -1 for an unregistered MIB name,
     * surfaced as EPERM, even for a CAP_NET_ADMIN caller. Preserve power
     * and keep channel/width reads usable until its kernel is updated. */
    if (errno != EOPNOTSUPP && errno != ENOTTY && (band || errno != EPERM))
      return -1;
    value->percentage = 0;
    strcpy(value->power, "unchanged");
    return 0;
  }
  strcpy(value->power, value->percentage <= 35   ? "low"
                       : value->percentage <= 70 ? "medium"
                                                 : "high");
  return 0;
}
static int radio_read(const char *target, char *output, size_t capacity) {
  int band = band_index(target);
  struct radio_config value;
  struct radio_channels caps;
  if (band < 0 || load_radio((unsigned)band, &value, &caps)) return -1;
  if (!caps.live) current_channels((unsigned)band, &value, &caps);
  char state[512];
  int n = radio_json(&value, state, sizeof(state));
  if (n < 1) return -1;
  struct buffer b;
  buffer_init(&b, output, capacity);
  buffer_printf(&b, "%.*s,\"operatingChannel\":%u,\"channelSource\":\"%s\",\"autoAvailable\":%s,\"channelOptions\":[",
                n - 1, state, value.operating_channel,
                caps.live ? "driver-regulatory" : "current-config-only",
                caps.live && band ? "true" : "false");
  for (unsigned i = 0; i < caps.count; i++) {
    buffer_printf(&b, "%s{\"channel\":%u,\"widths\":[", i ? "," : "", caps.option[i].channel);
    bool comma = false;
    for (unsigned slot = 0; slot < 3; slot++) if (caps.option[i].mask & (1u << slot)) {
      buffer_printf(&b, "%s%u", comma ? "," : "", slot == 2 ? 80 : slot == 1 ? 40 : 20);
      comma = true;
    }
    buffer_printf(&b, "]}");
  }
  buffer_printf(&b, "]");
  radio_observed_json(&b,&value);
  buffer_printf(&b,",\"twtResponderCapability\":%s",value.twt_responder ? "true" : "false");
  buffer_printf(&b,",\"txChains\":%u,\"rxChains\":%u,\"ofdmaIndependent\":false",value.tx_chains,value.rx_chains);
  buffer_printf(&b,"}");
  return b.failed ? -1 : (int)b.used;
}
static int radio_text(const char *source, unsigned band,
                      const struct radio_config *value, char *output,
                      size_t capacity) {
  static const char *const keys[] = {
      "channel=",          "ht_capab=",
      "vht_oper_chwidth=", "vht_oper_centr_freq_seg0_idx=",
      "he_oper_chwidth=",  "he_oper_centr_freq_seg0_idx="};
  struct buffer b;
  buffer_init(&b, output, capacity);
  for (const char *line = source; *line;) {
    const char *end = strchr(line, '\n');
    size_t n = end ? (size_t)(end - line) : strlen(line);
    bool replace = false;
    for (unsigned i = 0; i < 6; i++)
      if (n >= strlen(keys[i]) && !memcmp(line, keys[i], strlen(keys[i])))
        replace = true;
    if (!replace)
      buffer_printf(&b, "%.*s\n", (int)n, line);
    if (!end)
      break;
    line = end + 1;
  }
  unsigned channel = !strcmp(value->channel, "auto")
                         ? 0
                         : (unsigned)strtoul(value->channel, NULL, 10);
  buffer_printf(&b, "channel=%u\nht_capab=[SHORT-GI-20]%s\n", channel,
                value->width > 20
                    ? (value->secondary < 0 ? "[HT40-][SHORT-GI-40]"
                                              : "[HT40+][SHORT-GI-40]")
                    : "");
  if (band) {
    unsigned center = value->center ? value->center : channel;
    buffer_printf(&b,
                  "vht_oper_chwidth=%u\nvht_oper_centr_freq_seg0_idx=%u\nhe_"
                  "oper_chwidth=%u\nhe_oper_centr_freq_seg0_idx=%u\n",
                  value->width == 80 ? 1 : 0, center,
                  value->width == 80 ? 1 : 0, center);
  }
  return b.failed ? -1 : (int)b.used;
}
static int radio_allowed_keys(const struct json *j,int object,const char *const *keys,size_t count) {
  if (object<0 || j->t[object].type!='{') return -1;
  unsigned seen=0;
  for (int t=object+1;t<j->t[object].next;) {
    char key[40]; if (json_string(j,t,key,sizeof(key))<0) return -1;
    size_t i=0; for (;i<count && strcmp(key,keys[i]);i++);
    if (i==count || (seen & (1u<<i))) return -1;
    seen |= 1u<<i; t=j->t[j->t[t].next].next;
  }
  return 0;
}
static int radio_prepare(const struct json *j, int params, const char *target,
                         const char *directory) {
  const char *const keys[] = {"enabled", "channel", "width", "power",
                              "txpowerPercent", "suBeamforming", "muMimo", "ofdma", "twt", "airtimeFairness"};
  const char *const powers[] = {"low", "medium", "high", "unchanged", "custom"};
  int band = band_index(target);
  struct radio_config old, value;
  struct radio_channels caps;
  memset(&value, 0, sizeof(value));
  if (band < 0 || state_directory() || load_radio((unsigned)band, &old, &caps) ||
      radio_allowed_keys(j, params, keys, 10) ||
      settings_boolean(j, params, "enabled", &value.enabled) ||
      settings_string(j, params, "channel", value.channel,
                      sizeof(value.channel), true) < 0 ||
      settings_string(j, params, "power", value.power, sizeof(value.power),
                      true) < 0 ||
      settings_integer(j, params, "width", 20, 80, &value.width) ||
      !settings_enum(value.power, powers, 5) ||
      (value.width != 20 && value.width != 40 && value.width != 80) ||
      (!band && value.width == 80))
    return -1;
  for (unsigned i=0;i<5;i++) {
    value.feature[i]=old.feature[i];
    if (json_get(j,params,feature_keys[i]) >= 0) {
      bool enabled;
      if (old.feature[i]<0 || settings_boolean(j,params,feature_keys[i],&enabled)) return -1;
      value.feature[i]=enabled;
    }
  }
  if (value.feature[1] == 1 && value.feature[0] != 1) return -1;
  bool live = caps.live;
  unsigned channel = 0, slot = value.width == 80 ? 2 : value.width == 40 ? 1 : 0;
  bool automatic = !strcmp(value.channel, "auto");
  if ((!automatic && channel_number(value.channel, &channel)) ||
      (automatic && (!band || (!live && strcmp(old.channel, "auto"))))) return -1;
  if (!live) {
    /* An unavailable probe permits preserving the current geometry only. */
    if ((strcmp(value.channel, old.channel) && channel != old.operating_channel) ||
        value.width != old.width) return -1;
  } else {
    if (automatic && old.operating_channel &&
        find_channel(&caps, old.operating_channel, value.width)) channel = old.operating_channel;
    struct channel_option *option = find_channel(&caps, channel, value.width);
    if (!option) return -1;
    value.operating_channel = option->channel;
    value.secondary = option->secondary[slot];
    value.center = band ? (option->center[slot] - 5000) / 5 : 0;
  }
  bool custom = !strcmp(value.power, "custom");
  if (custom != (json_get(j, params, "txpowerPercent") >= 0))
    return -1;
  if (!strcmp(value.power, "unchanged"))
    value.percentage = old.percentage;
  else if (!old.percentage)
    return -1;
  else if (custom) {
    if (settings_integer(j, params, "txpowerPercent", 1, 100,
                         &value.percentage))
      return -1;
  } else
    value.percentage = !strcmp(value.power, "low")      ? 35
                       : !strcmp(value.power, "medium") ? 70
                                                        : 100;
  char path[128], name[40], source[CONF_MAX], candidate[CONF_MAX], state[512];
  state_path("radio", target, path, sizeof(path));
  if (settings_snapshot_file(directory, "radio-state", path))
    return -1;
  int n = radio_json(&old, state, sizeof(state));
  if (n < 0 ||
      settings_put(directory, "radio-old-state", state, (size_t)n, 0600))
    return -1;
  n = radio_json(&value, state, sizeof(state));
  if (n < 0 ||
      settings_put(directory, "radio-new-state", state, (size_t)n, 0600))
    return -1;
  for (unsigned zone = 0; zone < 3; zone++) {
    config_path(zone, (unsigned)band, path, sizeof(path));
    snprintf(name, sizeof(name), "radio-old%u", zone);
    if (settings_snapshot_file(directory, name, path))
      return -1;
    int count = settings_read_file(path, source, sizeof(source));
    if (count <= 0) {
      if (zone && count < 0 && errno == ENOENT) continue;
      explicit_bzero(source, sizeof(source));
      return -1;
    }
    struct radio_config concrete = value;
    if (automatic) snprintf(concrete.channel, sizeof(concrete.channel), "%u", value.operating_channel);
    if (!live) {
      /* Preserve validated existing PHY parameters when capability discovery fails. */
      n = (int)strlen(source);
      memcpy(candidate, source, (size_t)n + 1);
    } else n = radio_text(source, (unsigned)band, &concrete, candidate,
                   sizeof(candidate));
    snprintf(name, sizeof(name), "radio-new%u", zone);
    if (n < 0 || settings_put(directory, name, candidate, (size_t)n, 0600)) {
      explicit_bzero(source, sizeof(source));
      explicit_bzero(candidate, sizeof(candidate));
      return -1;
    }
  }
  explicit_bzero(source, sizeof(source));
  explicit_bzero(candidate, sizeof(candidate));
  return 0;
}
static int radio_apply_locked(const char *target, const char *directory,
                       bool rollback) {
  int band = band_index(target);
  char state[512], path[128], name[40], candidate[CONF_MAX];
  struct json j;
  bool enabled;
  unsigned power;
  if (band < 0 ||
      settings_get(directory, rollback ? "radio-old-state" : "radio-new-state",
                   state, sizeof(state)) <= 0 ||
      json_parse(&j, state, strlen(state)) ||
      settings_boolean(&j, 0, "enabled", &enabled) ||
      settings_integer(&j, 0, "txpowerPercent", 0, 100, &power))
    return -1;
  int result = 0;
  for (unsigned zone = 0; zone < 3; zone++)
    if (service(bss_services[zone][band], false))
      result = -1;
  for (unsigned zone = 0; zone < 3; zone++) {
    config_path(zone, (unsigned)band, path, sizeof(path));
    snprintf(name, sizeof(name), rollback ? "radio-old%u" : "radio-new%u",
             zone);
    if (!rollback &&
        settings_get(directory, name, candidate, sizeof(candidate)) < 0)
      continue;
    if (!mgmt_boot_restore && (rollback ? settings_restore_file(directory, name, path)
                 : settings_install(directory, name, path, 0600)))
      result = -1;
  }
  explicit_bzero(candidate, sizeof(candidate));
  state_path("radio", target, path, sizeof(path));
  if (rollback ? settings_restore_file(directory, "radio-state", path)
               : settings_install(directory, "radio-new-state", path, 0600))
    result = -1;
  if (link_up(root_interfaces[band], false) ||
      (power && radio_percentage((unsigned)band, &power, true)))
    return -1;
  for (unsigned i=0;i<5;i++) {
    int token=json_get(&j,0,feature_keys[i]);
    if (token < 0 || (j.t[token].type == 'p' && !strncmp(j.s+j.t[token].start,"null",4))) continue;
    bool selected;
    if (settings_boolean(&j,0,feature_keys[i],&selected)) return -1;
    unsigned desired=selected;
    if (radio_feature((unsigned)band,i,&desired,true)) return -1;
  }
  if (enabled) {
    /* During cold replay the root is already down. Select AP mode and
     * attach its bridge before the first open. Otherwise bss_bridge()
     * immediately closes a just-initialized device. Drivers that need
     * an open before changing mode retain the original sequence. */
    unsigned first = 0;
    if (mgmt_boot_restore) {
      struct wifi_config home;
      if (load_wifi(0, &home)) return -1;
      if (!home.enabled || !home.band[band] ||
          !bss_bridge(0, (unsigned)band, home.isolate))
        first = 1;
      explicit_bzero(&home, sizeof(home));
    }
    if (link_up(root_interfaces[band], true))
      result = -1;
    for (unsigned zone = first; zone < 3; zone++) {
      struct wifi_config wifi;
      if (load_wifi(zone, &wifi)) {
        result = -1;
        continue;
      }
      if (wifi.enabled && wifi.band[band] &&
          (ensure_virtual(zone, (unsigned)band) ||
           bss_bridge(zone, (unsigned)band, wifi.isolate) ||
           service(bss_services[zone][band], true)))
        result = -1;
      explicit_bzero(&wifi, sizeof(wifi));
    }
  } else if (link_up(root_interfaces[band], false))
    result = -1;
  if (check_bsses(band, directory))
    result = -1;
  /* G6 applies the reference-power delta while its root interface is up.
   * RTL8192cd consumes the stored percentage during the preceding restart. */
  if (band && enabled && power &&
      radio_percentage((unsigned)band, &power, true))
    result = -1;
  unsigned observed = 0;
  if (power &&
      (radio_percentage((unsigned)band, &observed, false) || observed != power))
    result = -1;
  for (unsigned i=0;i<5;i++) {
    int token=json_get(&j,0,feature_keys[i]);
    if (token < 0 || (j.t[token].type == 'p' && !strncmp(j.s+j.t[token].start,"null",4))) continue;
    bool selected; unsigned observed=0;
    if (settings_boolean(&j,0,feature_keys[i],&selected) ||
        radio_feature((unsigned)band,i,&observed,false) || observed != (unsigned)selected) result=-1;
  }
  return result;
}

static int radio_apply(const char *target, const char *directory, bool rollback) {
  int lock = fixed_open(RUNTIME "/radio-control.lock", O_RDWR | O_CREAT, 0600);
  if (lock < 0) return -1;
  if (flock(lock, LOCK_EX | LOCK_NB)) { close_fd(&lock); return -1; }
  int result = radio_apply_locked(target, directory, rollback);
  flock(lock, LOCK_UN);
  close_fd(&lock);
  return result;
}

static int zone_json(const struct zone_config *value, char *output,
                     size_t capacity) {
  struct buffer b;
  buffer_init(&b, output, capacity);
  buffer_printf(&b, "{\"configured\":%s,\"vlan\":%u,\"subnet\":",
                value->prefix ? "true" : "false", value->vlan);
  buffer_string(&b, value->subnet);
  buffer_printf(&b, ",\"gateway\":");
  buffer_string(&b, value->gateway);
  buffer_printf(&b, ",\"dhcpStart\":");
  buffer_string(&b, value->first);
  buffer_printf(&b, ",\"dhcpEnd\":");
  buffer_string(&b, value->last);
  buffer_printf(&b, "}");
  return b.failed ? -1 : (int)b.used;
}
static int parse_zone(const struct json *j, int object,
                      struct zone_config *value) {
  memset(value, 0, sizeof(*value));
  if (settings_integer(j, object, "vlan", 1, 4094, &value->vlan) ||
      settings_string(j, object, "subnet", value->subnet, sizeof(value->subnet),
                      true) < 0 ||
      settings_string(j, object, "gateway", value->gateway,
                      sizeof(value->gateway), true) < 0 ||
      settings_string(j, object, "dhcpStart", value->first,
                      sizeof(value->first), true) < 0 ||
      settings_string(j, object, "dhcpEnd", value->last, sizeof(value->last),
                      true) < 0 ||
      !settings_cidr(value->subnet, AF_INET))
    return -1;
  char copy[32];
  strcpy(copy, value->subnet);
  char *slash = strchr(copy, '/');
  *slash++ = 0;
  value->prefix = (unsigned)strtoul(slash, NULL, 10);
  if (value->prefix < 16 || value->prefix > 30)
    return -1;
  struct in_addr net, gw, first, last;
  uint32_t mask = UINT32_MAX << (32 - value->prefix);
  if (inet_pton(AF_INET, copy, &net) != 1 ||
      inet_pton(AF_INET, value->gateway, &gw) != 1 ||
      inet_pton(AF_INET, value->first, &first) != 1 ||
      inet_pton(AF_INET, value->last, &last) != 1)
    return -1;
  uint32_t network = ntohl(net.s_addr), gateway = ntohl(gw.s_addr),
           start = ntohl(first.s_addr), end = ntohl(last.s_addr),
           broadcast = network | ~mask;
  if ((network & mask) != network || (network >> 24) == 0 ||
      (network >> 24) == 127 || (network >> 24) >= 224 ||
      (gateway & mask) != network || gateway <= network ||
      gateway >= broadcast || start <= network || end >= broadcast ||
      start > end || (start & mask) != network || (end & mask) != network ||
      (gateway >= start && gateway <= end) || end - start >= 256)
    return -1;
  char canonical[32], address[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &net, address, sizeof(address));
  snprintf(canonical, sizeof(canonical), "%s/%u", address, value->prefix);
  return strcmp(canonical, value->subnet) ? -1 : 0;
}
static void dhcp_path(unsigned zone, char *path, size_t capacity) {
  if (!zone)
    snprintf(path, capacity, "/etc/udhcpd.conf");
  else
    snprintf(path, capacity, "/etc/udhcpd-%s.conf", zones[zone]);
}
static int load_zone(unsigned zone, struct zone_config *value) {
  memset(value, 0, sizeof(*value));
  char state[1024];
  struct json j;
  if (existing_state("zone", zones[zone], state, sizeof(state)) > 0 &&
      !json_parse(&j, state, strlen(state)))
    return parse_zone(&j, 0, value);
  if (zone)
    return 0;
  char text[CONF_MAX], path[128], masktext[INET_ADDRSTRLEN] = {0};
  dhcp_path(zone, path, sizeof(path));
  if (settings_read_file(path, text, sizeof(text)) <= 0)
    return -1;
  for (const char *line = text; *line;) {
    char key[32], one[64], two[64];
    int n = sscanf(line, "%31s %63s %63s", key, one, two);
    if (n >= 2 && !strcmp(key, "start") && settings_ipv4(one))
      strcpy(value->first, one);
    if (n >= 2 && !strcmp(key, "end") && settings_ipv4(one))
      strcpy(value->last, one);
    if (n == 3 && !strcmp(key, "option") && !strcmp(one, "router") &&
        settings_ipv4(two))
      strcpy(value->gateway, two);
    if (n == 3 && !strcmp(key, "option") && !strcmp(one, "subnet") &&
        settings_ipv4(two))
      strcpy(masktext, two);
    const char *end = strchr(line, '\n');
    if (!end)
      break;
    line = end + 1;
  }
  struct in_addr mask, gw, network;
  if (inet_pton(AF_INET, masktext, &mask) != 1 ||
      inet_pton(AF_INET, value->gateway, &gw) != 1)
    return -1;
  uint32_t bits = ntohl(mask.s_addr);
  while (bits & 0x80000000u) {
    value->prefix++;
    bits <<= 1;
  }
  if (bits || value->prefix < 16 || value->prefix > 30)
    return -1;
  network.s_addr = gw.s_addr & mask.s_addr;
  char address[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &network, address, sizeof(address));
  snprintf(value->subnet, sizeof(value->subnet), "%s/%u", address,
           value->prefix);
  char pvid[32];
  if (read_small("/sys/class/net/br0/bridge/default_pvid", pvid, sizeof(pvid)) >
      0)
    value->vlan = (unsigned)strtoul(pvid, NULL, 10);
  else if (mgmt_test)
    value->vlan = 1;
  if (value->vlan < 1 || value->vlan > 4094)
    return -1;
  return 0;
}
int wireless_zone_bridge(const char *zone, char *bridge, size_t capacity) {
  int index = zone_index(zone);
  if (index < 0 || strlen(bridges[index]) >= capacity)
    return -1;
  strcpy(bridge, bridges[index]);
  return 0;
}
int wireless_zone_network(const char *zone, char *gateway, size_t capacity,
                          unsigned *prefix) {
  int index = zone_index(zone);
  struct zone_config value;
  if (index < 0 || load_zone((unsigned)index, &value) || !value.prefix ||
      strlen(value.gateway) >= capacity)
    return -1;
  strcpy(gateway, value.gateway);
  *prefix = value.prefix;
  return 0;
}
static int zone_read(const char *target, char *output, size_t capacity) {
  int zone = zone_index(target);
  struct zone_config value;
  return zone < 0 || load_zone((unsigned)zone, &value)
             ? -1
             : zone_json(&value, output, capacity);
}
static bool zone_overlap(const struct zone_config *a,
                         const struct zone_config *b) {
  struct in_addr x, y;
  if (!a->prefix || !b->prefix)
    return false;
  if (inet_pton(AF_INET, a->gateway, &x) != 1 ||
      inet_pton(AF_INET, b->gateway, &y) != 1)
    return true;
  unsigned prefix = a->prefix < b->prefix ? a->prefix : b->prefix;
  uint32_t mask = UINT32_MAX << (32 - prefix);
  return (ntohl(x.s_addr) & mask) == (ntohl(y.s_addr) & mask);
}
static int zone_prepare(const struct json *j, int params, const char *target,
                        const char *directory) {
  const char *const keys[] = {"vlan", "subnet", "gateway", "dhcpStart",
                              "dhcpEnd"};
  int zone = zone_index(target);
  struct zone_config value, old;
  if (zone < 0 || state_directory() || json_keys(j, params, keys, 5) ||
      parse_zone(j, params, &value) || load_zone((unsigned)zone, &old))
    return -1;
  /* Home's vendor pseudoport mapping is not reassigned by this adapter. */
  if (!zone && value.vlan != old.vlan)
    return -1;
  if (zone && !old.prefix && if_nametoindex(bridges[zone]))
    return -1;
  for (unsigned other = 0; other < 3; other++)
    if (other != (unsigned)zone) {
      struct zone_config peer;
      if (load_zone(other, &peer) || zone_overlap(&value, &peer) ||
          (peer.prefix && peer.vlan == value.vlan))
        return -1;
    }
  char wan[IFNAMSIZ];
  if (read_small("/run/wan_iface", wan, sizeof(wan)) > 0) {
    wan[strcspn(wan, "\r\n")] = 0;
    char *dot = strrchr(wan, '.');
    if (dot && (unsigned)strtoul(dot + 1, NULL, 10) == value.vlan)
      return -1;
  }
  struct ifaddrs *interfaces = NULL;
  if (!mgmt_test && getifaddrs(&interfaces))
    return -1;
  for (struct ifaddrs *it = interfaces; it; it = it->ifa_next)
    if (it->ifa_addr && it->ifa_addr->sa_family == AF_INET &&
        strcmp(it->ifa_name, bridges[zone]) && strcmp(it->ifa_name, "lo")) {
      struct sockaddr_in *a = (struct sockaddr_in *)it->ifa_addr,
                         *m = (struct sockaddr_in *)it->ifa_netmask;
      struct zone_config peer = {0};
      if (!m)
        continue;
      inet_ntop(AF_INET, &a->sin_addr, peer.gateway, sizeof(peer.gateway));
      uint32_t mask = ntohl(m->sin_addr.s_addr);
      while (mask & 0x80000000u) {
        peer.prefix++;
        mask <<= 1;
      }
      if (zone_overlap(&value, &peer)) {
        freeifaddrs(interfaces);
        return -1;
      }
    }
  freeifaddrs(interfaces);
  char state[1024], path[128];
  int n = zone_json(&value, state, sizeof(state));
  if (n < 0 || settings_put(directory, "zone-new", state, (size_t)n, 0600))
    return -1;
  n = zone_json(&old, state, sizeof(state));
  if (n < 0 || settings_put(directory, "zone-old", state, (size_t)n, 0600))
    return -1;
  state_path("zone", target, path, sizeof(path));
  if (settings_snapshot_file(directory, "zone-state", path))
    return -1;
  dhcp_path((unsigned)zone, path, sizeof(path));
  if (settings_snapshot_file(directory, "zone-dhcp", path) ||
      settings_snapshot_file(directory, "zone-dns", "/etc/dnsmasq-zones.conf"))
    return -1;
  struct in_addr mask;
  mask.s_addr = htonl(UINT32_MAX << (32 - value.prefix));
  char masktext[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, &mask, masktext, sizeof(masktext));
  char config[CONF_MAX];
  struct buffer b;
  buffer_init(&b, config, sizeof(config));
  buffer_printf(
      &b,
      "start %s\nend %s\ninterface %s\nlease_file "
      "/var/lib/misc/udhcpd%s%s.leases\nnotify_file /usr/sbin/gpio-lease-notify\noption subnet %s\noption router "
      "%s\noption dns %s\noption lease 86400\nmax_leases 256\n",
      value.first, value.last, bridges[zone], zone ? "-" : "",
      zone ? target : "", masktext, value.gateway, value.gateway);
  char previous[CONF_MAX];
  if (settings_read_file(path, previous, sizeof(previous)) > 0)
    for (char *line = previous; *line;) {
      char *end = strchr(line, '\n');
      size_t length = end ? (size_t)(end - line) : strlen(line);
      if (end) *end = '\0';
      char keyword[32];
      if (sscanf(line, "%31s", keyword) == 1 && !strcasecmp(keyword, "static_lease")) {
        char ip[16];
        struct in_addr address, gateway;
        if (sscanf(line, "%*s %*s %15s", ip) != 1 ||
            inet_pton(AF_INET, ip, &address) != 1 ||
            inet_pton(AF_INET, value.gateway, &gateway) != 1) return -1;
        uint32_t net = gateway.s_addr & mask.s_addr;
        if ((address.s_addr & mask.s_addr) != net || address.s_addr == net ||
            address.s_addr == (net | ~mask.s_addr) || address.s_addr == gateway.s_addr) {
          const char reason[] = "reservation_outside_zone";
          settings_put(directory, "adapter-failure", reason, sizeof(reason)-1, 0600);
          return -1;
        }
        buffer_printf(&b, "%.*s\n", (int)length, line);
      }
      if (!end)
        break;
      line = end + 1;
    }
  if (b.failed ||
      settings_put(directory, "zone-new-dhcp", config, b.used, 0600))
    return -1;
  buffer_init(&b, config, sizeof(config));
  for (unsigned index = 0; index < 3; index++) {
    struct zone_config peer;
    if (index == (unsigned)zone)
      peer = value;
    else if (load_zone(index, &peer))
      return -1;
    if (peer.prefix)
      buffer_printf(&b, "interface=%s\nno-dhcp-interface=%s\n", bridges[index],
                    bridges[index]);
  }
  return b.failed
             ? -1
             : settings_put(directory, "zone-new-dns", config, b.used, 0600);
}
static int zone_desired(const char *directory, bool rollback,
                        struct zone_config *value) {
  char text[1024];
  struct json j;
  if (settings_get(directory, rollback ? "zone-old" : "zone-new", text,
                   sizeof(text)) <= 0 ||
      json_parse(&j, text, strlen(text)))
    return -1;
  bool configured;
  if (settings_boolean(&j, 0, "configured", &configured))
    return -1;
  if (!configured) {
    memset(value, 0, sizeof(*value));
    return 0;
  }
  return parse_zone(&j, 0, value);
}
static int zone_apply(const char *target, const char *directory,
                      bool rollback) {
  int zone = zone_index(target);
  struct zone_config value;
  if (zone < 0 || zone_desired(directory, rollback, &value))
    return -1;
  char number[16], address[32], path[128], service_name[64];
  int result = 0;
  snprintf(service_name, sizeof(service_name), zone ? "udhcpd-%s" : "udhcpd",
           zone ? target : "");
  if (service(service_name, false))
    result = -1;
  if (zone && value.prefix) {
    snprintf(number, sizeof(number), "%u", value.vlan);
    if (!if_nametoindex(bridges[zone])) {
      const char *const create[] = {"/usr/sbin/ip-full",
                                    "link",
                                    "add",
                                    "name",
                                    bridges[zone],
                                    "type",
                                    "bridge",
                                    "vlan_filtering",
                                    "1",
                                    "vlan_default_pvid",
                                    number,
                                    NULL};
      if (execute(create))
        return -1;
    }
    /* Wi-Fi zones own separate bridges and internal PVIDs. Physical LAN
     * trunk membership requires a separately verified switch-port adapter. */
    const char *const configure[] = {"/usr/sbin/ip-full",
                                     "link",
                                     "set",
                                     "dev",
                                     bridges[zone],
                                     "type",
                                     "bridge",
                                     "vlan_filtering",
                                     "1",
                                     "vlan_default_pvid",
                                     number,
                                     NULL};
    if (execute(configure))
      return -1;
    char ipv6[128];
    snprintf(ipv6, sizeof(ipv6), "net.ipv6.conf.%s.disable_ipv6=1",
             bridges[zone]);
    const char *const disable6[] = {"/sbin/sysctl", "-w", ipv6, NULL};
    if (execute(disable6))
      return -1;
    if (link_up(bridges[zone], true))
      return -1;
  }
  if (value.prefix) {
    const char *const flush[] = {
        "/usr/sbin/ip-full", "-4",    "address", "flush", "dev",
        bridges[zone],       "scope", "global",  NULL};
    snprintf(address, sizeof(address), "%s/%u", value.gateway, value.prefix);
    const char *const add[] = {
        "/usr/sbin/ip-full", "address", "add", address, "dev",
        bridges[zone],       NULL};
    if (execute(flush) || execute(add))
      result = -1;
  } else if (zone) {
    const char *const remove[] = {"/usr/sbin/ip-full", "link", "delete", "dev",
                                  bridges[zone],       NULL};
    if (execute(remove))
      result = -1;
  }
  dhcp_path((unsigned)zone, path, sizeof(path));
  if (rollback ? settings_restore_file(directory, "zone-dhcp", path)
               : settings_install(directory, "zone-new-dhcp", path, 0600))
    result = -1;
  state_path("zone", target, path, sizeof(path));
  if (rollback ? settings_restore_file(directory, "zone-state", path)
               : settings_install(directory, "zone-new", path, 0600))
    result = -1;
  if (rollback ? settings_restore_file(directory, "zone-dns",
                                       "/etc/dnsmasq-zones.conf")
               : settings_install(directory, "zone-new-dns",
                                  "/etc/dnsmasq-zones.conf", 0600))
    result = -1;
  if (policy_reconcile())
    result = -1;
  if (value.prefix && service(service_name, true))
    result = -1;
  return result;
}

const struct settings_adapter wireless_adapters[] = {
    {"wifi", true, wifi_read, wifi_prepare, wifi_apply, NULL},
    {"radio", true, radio_read, radio_prepare, radio_apply, NULL},
    {"zone", true, zone_read, zone_prepare, zone_apply, NULL}};
const size_t wireless_adapter_count =
    sizeof(wireless_adapters) / sizeof(wireless_adapters[0]);

int wireless_service_enabled(const char *name) {
  for (unsigned zone = 0; zone < 3; zone++)
    for (unsigned band = 0; band < 2; band++) {
      if (strcmp(name, bss_services[zone][band])) continue;
      struct wifi_config wifi;
      if (load_wifi(zone, &wifi)) return -1;
      bool enabled = wifi.enabled && wifi.band[band];
      explicit_bzero(&wifi, sizeof(wifi));
      char state[512];
      int length = existing_state("radio", band ? "r5" : "r24", state, sizeof(state));
      if (length >= 0) {
        struct json json;
        bool radio;
        if (json_parse(&json, state, (size_t)length) ||
            settings_boolean(&json, 0, "enabled", &radio)) return -1;
        enabled = enabled && radio;
      } else if (errno != ENOENT) return -1;
      return enabled ? 1 : 0;
    }
  return -1;
}
int wireless_saved_power(const char *target) {
  char state[512];
  int length = existing_state("radio", target, state, sizeof(state));
  if (length < 0) return errno == ENOENT ? 100 : -1;
  struct json json;
  unsigned power;
  if (json_parse(&json, state, (size_t)length) ||
      settings_integer(&json, 0, "txpowerPercent", 1, 100, &power)) return -1;
  return (int)power;
}
int wireless_start_confirmed(void) {
  for (unsigned zone = 1; zone < 3; zone++) {
    struct zone_config config;
    if (load_zone(zone,&config)) return -1;
    if (config.prefix) {
      char name[48];
      snprintf(name,sizeof(name),"udhcpd-%s",zones[zone]);
      if (service(name,true)) return -1;
    }
  }
  for (unsigned zone = 1; zone < 3; zone++)
    for (unsigned band = 0; band < 2; band++) {
      int enabled = wireless_service_enabled(bss_services[zone][band]);
      if (enabled < 0 || (enabled && service(bss_services[zone][band], true))) return -1;
    }
  return 0;
}
