/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "vpn.h"
#include "platform.h"
#include "policy.h"
#include "wireless.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/magic.h>
#include <net/if.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

#define WG_DIRECTORY RUNTIME "/mgmtd/vpn"
#define WG_IMPORT_MAX 8192
#define WG_PEERS_MAX 8
#define WG_PREFIXES_MAX 16
#define WG_DEFAULT_ADDRESS "10.30.0.1/24"
struct wg_peer {
  char key[45], secret[45], allowed[1024], endpoint[320], name[64];
  unsigned keepalive;
};
struct wg_profile {
  char key[45], address[256], dns[128], name[64];
  unsigned mtu, port, count;
  bool enabled;
  struct wg_peer peers[WG_PEERS_MAX];
};

static bool target_valid(const char *target) {
  return !strcmp(target, "server") ||
         (strlen(target) == 6 && !memcmp(target, "wg-ui", 5) &&
          target[5] >= '0' && target[5] <= '3');
}
static const char *interface_name(const char *target) {
  return !strcmp(target, "server") ? "wg0" : target;
}
static void storage_path(char *output, size_t capacity, const char *target,
                         const char *suffix) {
  snprintf(output, capacity, WG_DIRECTORY "/%s.%s", interface_name(target),
           suffix);
}
static int ensure_directory(void) {
  int fd = fixed_open(RUNTIME "/mgmtd", O_RDONLY | O_DIRECTORY, 0);
  struct stat st;
  struct statfs fs;
  if (fd < 0 || fstat(fd, &st) || st.st_uid != (mgmt_test ? geteuid() : 0) ||
      fstatfs(fd, &fs) ||
      (!mgmt_test && (unsigned long)fs.f_type != (unsigned long)TMPFS_MAGIC &&
       (unsigned long)fs.f_type != (unsigned long)RAMFS_MAGIC)) {
    close_fd(&fd);
    return -1;
  }
  if (mkdirat(fd, "vpn", 0700) && errno != EEXIST) {
    close_fd(&fd);
    return -1;
  }
  close_fd(&fd);
  fd = fixed_open(WG_DIRECTORY, O_RDONLY | O_DIRECTORY, 0);
  bool ok = fd >= 0 && !fstat(fd, &st) &&
            st.st_uid == (mgmt_test ? geteuid() : 0) && !(st.st_mode & 0077);
  close_fd(&fd);
  return ok ? 0 : -1;
}
static char *trim(char *text) {
  while (*text == ' ' || *text == '\t' || *text == '\r')
    text++;
  size_t n = strlen(text);
  while (n &&
         (text[n - 1] == ' ' || text[n - 1] == '\t' || text[n - 1] == '\r'))
    text[--n] = 0;
  return text;
}
static bool key_valid(const char *value) {
  if (strlen(value) != 44 || value[43] != '=')
    return false;
  unsigned char raw[36];
  char canonical[49];
  int n = EVP_DecodeBlock(raw, (const unsigned char *)value, 44);
  if (n != 33)
    return false;
  EVP_EncodeBlock((unsigned char *)canonical, raw, 32);
  unsigned nonzero = 0;
  for (unsigned i = 0; i < 32; i++)
    nonzero |= raw[i];
  explicit_bzero(raw, sizeof(raw));
  return nonzero && strcmp(canonical, value) == 0;
}
static bool unsigned_value(const char *text, unsigned maximum,
                           unsigned *value) {
  if (!*text)
    return false;
  unsigned n = 0;
  for (; *text; text++) {
    if (*text < '0' || *text > '9' || n > maximum / 10)
      return false;
    n = n * 10 + (unsigned)(*text - '0');
    if (n > maximum)
      return false;
  }
  *value = n;
  return true;
}
static bool csv_valid(const char *value, bool prefixes, unsigned maximum) {
  if (!*value)
    return false;
  char copy[1024];
  if (strlen(value) >= sizeof(copy))
    return false;
  strcpy(copy, value);
  unsigned count = 0;
  char *save;
  for (char *token = strtok_r(copy, ",", &save); token;
       token = strtok_r(NULL, ",", &save)) {
    token = trim(token);
    if (++count > maximum)
      return false;
    if (prefixes) {
      if (!settings_cidr(token, AF_INET) && !settings_cidr(token, AF_INET6))
        return false;
    } else if (!settings_ipv4(token) && !settings_ipv6(token))
      return false;
  }
  return count > 0;
}
static bool endpoint_valid(const char *text) {
  char host[256];
  const char *port;
  if (*text == '[') {
    const char *end = strchr(text, ']');
    if (!end || end[1] != ':' || (size_t)(end - text - 1) >= sizeof(host))
      return false;
    memcpy(host, text + 1, (size_t)(end - text - 1));
    host[end - text - 1] = 0;
    port = end + 2;
    if (!settings_ipv6(host))
      return false;
  } else {
    const char *end = strrchr(text, ':');
    if (!end || (size_t)(end - text) >= sizeof(host))
      return false;
    memcpy(host, text, (size_t)(end - text));
    host[end - text] = 0;
    port = end + 1;
    if (!settings_ipv4(host) && !settings_hostname(host))
      return false;
  }
  unsigned number;
  return unsigned_value(port, 65535, &number) && number > 0;
}

/* Parse only the native WireGuard data grammar. wg-quick shell directives,
 * unknown fields, duplicate fields and unsupported sections are rejected. */
static int parse_profile(const char *source, struct wg_profile *profile,
                         bool generated) {
  if (strlen(source) > WG_IMPORT_MAX)
    return -1;
  char copy[WG_IMPORT_MAX + 1];
  strcpy(copy, source);
  memset(profile, 0, sizeof(*profile));
  profile->mtu = 1420;
  unsigned interface_fields = 0, peer_fields = 0;
  enum { NONE, INTERFACE, PEER } section = NONE;
  char *save;
  for (char *line = strtok_r(copy, "\n", &save); line;
       line = strtok_r(NULL, "\n", &save)) {
    line = trim(line);
    if (!*line || *line == '#' || *line == ';')
      continue;
    char *comment = strchr(line, '#');
    if (comment)
      *comment = 0;
    line = trim(line);
    if (*line == '[') {
      if (!strcmp(line, "[Interface]") && section == NONE)
        section = INTERFACE;
      else if (!strcmp(line, "[Peer]") && section != NONE &&
               profile->count < WG_PEERS_MAX) {
        if (section == PEER && (peer_fields & 5) != 5)
          goto invalid;
        section = PEER;
        profile->count++;
        peer_fields = 0;
      } else
        goto invalid;
      continue;
    }
    char *equal = strchr(line, '=');
    if (!equal)
      goto invalid;
    *equal++ = 0;
    char *key = trim(line), *value = trim(equal);
    unsigned bit = 0;
    if (section == INTERFACE) {
      if (!strcmp(key, "PrivateKey")) {
        bit = 1;
        if (!key_valid(value))
          goto invalid;
        strcpy(profile->key, value);
      } else if (!strcmp(key, "Address")) {
        bit = 2;
        if (strlen(value) >= sizeof(profile->address) ||
            !csv_valid(value, true, 4))
          goto invalid;
        strcpy(profile->address, value);
      } else if (!strcmp(key, "DNS")) {
        bit = 4;
        if (strlen(value) >= sizeof(profile->dns) ||
            !csv_valid(value, false, 3))
          goto invalid;
        strcpy(profile->dns, value);
      } else if (!strcmp(key, "MTU")) {
        bit = 8;
        if (!unsigned_value(value, 1500, &profile->mtu) || profile->mtu < 576)
          goto invalid;
      } else if (!strcmp(key, "ListenPort")) {
        bit = 16;
        if (!unsigned_value(value, 65535, &profile->port))
          goto invalid;
      } else if (generated && !strcmp(key, "FwMark")) {
        bit = 32;
        if (strcmp(value, "524288"))
          goto invalid;
      } else
        goto invalid;
      if (interface_fields & bit)
        goto invalid;
      interface_fields |= bit;
    } else if (section == PEER) {
      struct wg_peer *peer = &profile->peers[profile->count - 1];
      if (!strcmp(key, "PublicKey")) {
        bit = 1;
        if (!key_valid(value))
          goto invalid;
        strcpy(peer->key, value);
      } else if (!strcmp(key, "PresharedKey")) {
        bit = 2;
        if (!key_valid(value))
          goto invalid;
        strcpy(peer->secret, value);
      } else if (!strcmp(key, "AllowedIPs")) {
        bit = 4;
        if (strlen(value) >= sizeof(peer->allowed) ||
            !csv_valid(value, true, WG_PREFIXES_MAX))
          goto invalid;
        strcpy(peer->allowed, value);
      } else if (!strcmp(key, "Endpoint")) {
        bit = 8;
        if (!endpoint_valid(value))
          goto invalid;
        strcpy(peer->endpoint, value);
      } else if (!strcmp(key, "PersistentKeepalive")) {
        bit = 16;
        if (!unsigned_value(value, 65535, &peer->keepalive))
          goto invalid;
      } else
        goto invalid;
      if (peer_fields & bit)
        goto invalid;
      peer_fields |= bit;
    } else
      goto invalid;
  }
  if (!(interface_fields & 1) || (section == PEER && (peer_fields & 5) != 5))
    goto invalid;
  for (unsigned i = 0; i < profile->count; i++)
    for (unsigned k = 0; k < i; k++)
      if (!strcmp(profile->peers[i].key, profile->peers[k].key))
        goto invalid;
  if (strchr(profile->address, ':') && profile->mtu < 1280)
    goto invalid;
  explicit_bzero(copy, sizeof(copy));
  return 0;
invalid:
  explicit_bzero(copy, sizeof(copy));
  explicit_bzero(profile, sizeof(*profile));
  return -1;
}
static int serialize_config(const struct wg_profile *profile, char *output,
                            size_t capacity) {
  struct buffer b;
  buffer_init(&b, output, capacity);
  /* Independent WireGuard transport bypasses the router's Tailscale exit-node
   * policy. The imported profile cannot select arbitrary routing mark bits. */
  buffer_printf(&b, "[Interface]\nPrivateKey=%s\nFwMark=524288\n",
                profile->key);
  if (profile->port)
    buffer_printf(&b, "ListenPort=%u\n", profile->port);
  for (unsigned i = 0; i < profile->count; i++) {
    const struct wg_peer *peer = &profile->peers[i];
    buffer_printf(&b, "\n[Peer]\nPublicKey=%s\nAllowedIPs=%s\n", peer->key,
                  peer->allowed);
    if (*peer->secret)
      buffer_printf(&b, "PresharedKey=%s\n", peer->secret);
    if (*peer->endpoint)
      buffer_printf(&b, "Endpoint=%s\n", peer->endpoint);
    if (peer->keepalive)
      buffer_printf(&b, "PersistentKeepalive=%u\n", peer->keepalive);
  }
  return b.failed ? -1 : (int)b.used;
}
static int public_key(const char *private, char output[45]) {
  unsigned char raw[36], public[32];
  size_t length = sizeof(public);
  if (EVP_DecodeBlock(raw, (const unsigned char *)private, 44) != 33)
    return -1;
  EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, raw, 32);
  bool ok =
      key && EVP_PKEY_get_raw_public_key(key, public, &length) && length == 32;
  EVP_PKEY_free(key);
  explicit_bzero(raw, sizeof(raw));
  if (!ok)
    return -1;
  EVP_EncodeBlock((unsigned char *)output, public, 32);
  explicit_bzero(public, sizeof(public));
  return 0;
}
static int generate_key(char output[45]) {
  unsigned char raw[32];
  if (random_bytes(raw, sizeof(raw)))
    return -1;
  raw[0] &= 248;
  raw[31] &= 127;
  raw[31] |= 64;
  EVP_EncodeBlock((unsigned char *)output, raw, 32);
  explicit_bzero(raw, sizeof(raw));
  return 0;
}
static int serialize_metadata(const struct wg_profile *profile,
                              const char *target, char *output,
                              size_t capacity) {
  struct buffer b;
  buffer_init(&b, output, capacity);
  char public[45];
  if (public_key(profile->key, public))
    return -1;
  buffer_printf(&b, "{\"id\":");
  buffer_string(&b, interface_name(target));
  buffer_printf(&b, ",\"interface\":");
  buffer_string(&b, interface_name(target));
  buffer_printf(&b, ",\"name\":");
  buffer_string(&b, *profile->name ? profile->name : interface_name(target));
  buffer_printf(&b, ",\"enabled\":%s,\"port\":%u,\"mtu\":%u,\"publicKey\":",
                profile->enabled ? "true" : "false", profile->port,
                profile->mtu);
  buffer_string(&b, public);
  buffer_printf(&b, ",\"address\":");
  buffer_string(&b, profile->address);
  buffer_printf(&b, ",\"dns\":");
  buffer_string(&b, profile->dns);
  buffer_printf(&b, ",\"endpoint\":");
  buffer_string(&b, profile->count ? profile->peers[0].endpoint : "");
  buffer_printf(&b, ",\"allowedIps\":");
  buffer_string(&b, profile->count ? profile->peers[0].allowed : "");
  buffer_printf(&b, ",\"peers\":[");
  for (unsigned i = 0; i < profile->count; i++) {
    const struct wg_peer *peer = &profile->peers[i];
    buffer_printf(&b, "%s{\"pubkey\":", i ? "," : "");
    buffer_string(&b, peer->key);
    buffer_printf(&b, ",\"name\":");
    buffer_string(&b, peer->name);
    buffer_printf(&b, ",\"allowed\":");
    buffer_string(&b, peer->allowed);
    buffer_printf(&b, "}");
  }
  buffer_printf(&b, "]}");
  return b.failed ? -1 : (int)b.used;
}
static int read_metadata(const char *target, char *output, size_t capacity) {
  char path[128];
  storage_path(path, sizeof(path), target, "json");
  int n = settings_read_file(path, output, capacity);
  if (n >= 0)
    return n;
  struct buffer b;
  buffer_init(&b, output, capacity);
  buffer_printf(&b, "{\"id\":");
  buffer_string(&b, interface_name(target));
  buffer_printf(&b, ",\"interface\":");
  buffer_string(&b, interface_name(target));
  buffer_printf(&b, ",\"name\":");
  buffer_string(&b, interface_name(target));
  buffer_printf(&b,
                ",\"enabled\":false,\"port\":51820,\"address\":\"%s\",\"dns\":"
                "\"\",\"allowedIps\":\"\",\"endpoint\":\"\",\"peers\":[]}",
                !strcmp(target, "server") ? WG_DEFAULT_ADDRESS : "");
  return b.failed ? -1 : (int)b.used;
}
static int read_adapter(const char *target, char *output, size_t capacity) {
  if (target_valid(target))
    return read_metadata(target, output, capacity);
  if (strcmp(target, "all"))
    return -1;
  struct buffer b;
  buffer_init(&b, output, capacity);
  char entry[4096];
  buffer_printf(&b, "{\"profiles\":[");
  bool first = true;
  for (unsigned i = 0; i < 4; i++) {
    char name[8], path[128];
    snprintf(name, sizeof(name), "wg-ui%u", i);
    storage_path(path, sizeof(path), name, "json");
    if (settings_read_file(path, entry, sizeof(entry)) > 0) {
      buffer_printf(&b, "%s%s", first ? "" : ",", entry);
      first = false;
    }
  }
  buffer_printf(&b, "],\"server\":");
  if (read_metadata("server", entry, sizeof(entry)) < 0)
    return -1;
  buffer_printf(&b, "%s}", entry);
  return b.failed ? -1 : (int)b.used;
}
static int load_profile(const char *target, struct wg_profile *profile) {
  char path[128], config[WG_IMPORT_MAX + 1], metadata[4096];
  storage_path(path, sizeof(path), target, "conf");
  int n = settings_read_file(path, config, sizeof(config));
  if (n < 0) {
    memset(profile, 0, sizeof(*profile));
    profile->mtu = 1420;
    profile->port = 51820;
    if (!strcmp(target, "server"))
      strcpy(profile->address, WG_DEFAULT_ADDRESS);
    return generate_key(profile->key);
  }
  if (parse_profile(config, profile, true)) {
    explicit_bzero(config, sizeof(config));
    return -1;
  }
  explicit_bzero(config, sizeof(config));
  if (read_metadata(target, metadata, sizeof(metadata)) < 0)
    return -1;
  struct json json;
  if (json_parse(&json, metadata, strlen(metadata)))
    return -1;
  if (settings_string(&json, 0, "address", profile->address,
                      sizeof(profile->address), false) < 0 ||
      settings_string(&json, 0, "dns", profile->dns, sizeof(profile->dns),
                      false) < 0 ||
      settings_string(&json, 0, "name", profile->name, sizeof(profile->name),
                      false) < 0 ||
      settings_boolean(&json, 0, "enabled", &profile->enabled))
    return -1;
  int peers = json_get(&json, 0, "peers");
  if (peers < 0 || json.t[peers].type != '[')
    return -1;
  for (unsigned i = 0; i < profile->count; i++) {
    snprintf(profile->peers[i].name, sizeof(profile->peers[i].name), "Peer %u",
             i + 1);
    for (int item = peers + 1; item < json.t[peers].next;
         item = json.t[item].next) {
      char key[45], name[64];
      if (settings_string(&json, item, "pubkey", key, sizeof(key), true) < 0 ||
          settings_string(&json, item, "name", name, sizeof(name), false) < 0)
        return -1;
      if (*name && !strcmp(key, profile->peers[i].key))
        strcpy(profile->peers[i].name, name);
    }
  }
  return 0;
}
/* Only managed client interfaces can share provider-issued host addresses.
 * Prefix routes and server addresses must never be treated as client aliases. */
static bool shared_client_host(const char *interface, unsigned prefix,
                               unsigned bytes, const struct ifaddrs *entry) {
  if (prefix != bytes * 8 || strncmp(interface, "wg-ui", 5) ||
      strncmp(entry->ifa_name, "wg-ui", 5) || !target_valid(entry->ifa_name) ||
      !wg_profile_enabled(entry->ifa_name))
    return false;
  const unsigned char *mask = bytes == 4
      ? (const unsigned char *)&((struct sockaddr_in *)entry->ifa_netmask)->sin_addr
      : ((struct sockaddr_in6 *)entry->ifa_netmask)->sin6_addr.s6_addr;
  for (unsigned i = 0; i < bytes; ++i)
    if (mask[i] != 255) return false;
  return true;
}

static bool server_network(const char *cidr, uint32_t *addr, unsigned *prefix) {
  char text[32];
  struct in_addr a;
  if (!settings_cidr(cidr, AF_INET) || strlen(cidr) >= sizeof(text)) return false;
  strcpy(text, cidr);
  char *slash = strchr(text, '/');
  *slash++ = 0;
  if (!unsigned_value(slash, 30, prefix) || !*prefix ||
      inet_pton(AF_INET, text, &a) != 1) return false;
  *addr = ntohl(a.s_addr);
  return (*addr >> 24) && (*addr >> 24) != 127 && (*addr >> 24) < 224;
}

static bool server_address(char address[256], const char *subnet) {
  uint32_t net, old;
  unsigned bits, old_bits;
  if (!server_network(subnet, &net, &bits)) return false;
  uint32_t mask = UINT32_MAX << (32 - bits);
  if (net & ~mask) return false;
  /* A port-only edit must preserve an existing non-.1 server address. */
  if (server_network(address, &old, &old_bits) && old_bits == bits &&
      (old & mask) == net && old != net && old != (net | ~mask)) return true;
  struct in_addr gw = {.s_addr = htonl(net + 1)};
  char text[INET_ADDRSTRLEN];
  if (!inet_ntop(AF_INET, &gw, text, sizeof(text))) return false;
  snprintf(address, 256, "%s/%u", text, bits);
  return true;
}

static bool server_conflict(const char *address) {
  uint32_t addr;
  unsigned bits;
  if (!server_network(address, &addr, &bits)) return true;
  uint32_t host = UINT32_MAX >> bits;
  if (!(addr & host) || (addr & host) == host) return true;
  const char *const zones[] = {"home", "iot", "guest"};
  for (unsigned i = 0; i < 3; i++) {
    char gateway[INET_ADDRSTRLEN];
    unsigned prefix;
    struct in_addr gw;
    if (wireless_zone_network(zones[i], gateway, sizeof(gateway), &prefix)) {
      if (!i) return true;
      continue;
    }
    if (!prefix || prefix > 32 || inet_pton(AF_INET, gateway, &gw) != 1) return true;
    unsigned common = prefix < bits ? prefix : bits;
    if (!((ntohl(gw.s_addr) ^ addr) >> (32 - common))) return true;
  }
  return false;
}

static bool addresses_available(const char *addresses, const char *interface) {
  if (mgmt_test)
    return true;
  struct ifaddrs *interfaces;
  if (getifaddrs(&interfaces))
    return false;
  bool valid = true;
  char copy[256];
  snprintf(copy, sizeof(copy), "%s", addresses);
  char *save;
  for (char *address = strtok_r(copy, ",", &save); address && valid;
       address = strtok_r(NULL, ",", &save)) {
    address = trim(address);
    int family = strchr(address, ':') ? AF_INET6 : AF_INET;
    char *slash = strrchr(address, '/');
    if (!slash) {
      valid = false;
      break;
    }
    *slash++ = 0;
    unsigned prefix;
    unsigned char candidate[16] = {0};
    unsigned bytes = family == AF_INET ? 4 : 16;
    if (!unsigned_value(slash, bytes * 8, &prefix) ||
        inet_pton(family, address, candidate) != 1) {
      valid = false;
      break;
    }
    static const unsigned char zero[16];
    if (!memcmp(candidate, zero, bytes) ||
        (family == AF_INET6 && candidate[0] == 0xff)) {
      valid = false;
      break;
    }
    for (struct ifaddrs *entry = interfaces; entry; entry = entry->ifa_next) {
      if (!entry->ifa_addr || !entry->ifa_netmask ||
          entry->ifa_addr->sa_family != family ||
          !strcmp(entry->ifa_name, interface))
        continue;
      const unsigned char *existing;
      if (family == AF_INET) {
        existing = (const unsigned char *)&(
                       (const struct sockaddr_in *)entry->ifa_addr)
                       ->sin_addr;
      } else {
        existing =
            ((const struct sockaddr_in6 *)entry->ifa_addr)->sin6_addr.s6_addr;
        /* Link-local prefixes are scoped independently to each interface. */
        if (candidate[0] == 0xfe && (candidate[1] & 0xc0) == 0x80 &&
            IN6_IS_ADDR_LINKLOCAL(
                &((const struct sockaddr_in6 *)entry->ifa_addr)->sin6_addr))
          continue;
      }
      /* A tunnel prefix may overlap a LAN. The VLAN routing rules take
       * precedence, but the same local IP cannot identify two interfaces. */
      if (!memcmp(candidate, existing, bytes) &&
          !shared_client_host(interface, prefix, bytes, entry)) {
        valid = false;
        break;
      }
    }
  }
  freeifaddrs(interfaces);
  return valid;
}
static int prepare_adapter(const struct json *json, int params,
                           const char *target, const char *directory) {
  if (!target_valid(target) || ensure_directory())
    return -1;
  char action[20];
  if (settings_string(json, params, "action", action, sizeof(action), true) < 0)
    return -1;
  struct wg_profile profile;
  if (load_profile(target, &profile))
    return -1;
  int result = -1;
  bool remove = false;
  if (!strcmp(action, "import") && strcmp(target, "server")) {
    const char *const fields[] = {"action", "config", "name", "enabled"};
    char source[WG_IMPORT_MAX + 1];
    int config_length = json_string(json, json_get(json, params, "config"),
                                    source, sizeof(source));
    if (json_keys(json, params, fields, 4) || config_length <= 0 ||
        (size_t)config_length != strlen(source))
      goto done;
    if (parse_profile(source, &profile, false)) {
      explicit_bzero(source, sizeof(source));
      goto done;
    }
    explicit_bzero(source, sizeof(source));
    if (!profile.count || !*profile.address ||
        settings_string(json, params, "name", profile.name,
                        sizeof(profile.name), true) < 0 ||
        settings_boolean(json, params, "enabled", &profile.enabled))
      goto done;
  } else if (!strcmp(action, "configure") && !strcmp(target, "server")) {
    bool network = json_get(json, params, "subnet") >= 0;
    const char *const fields[] = {"action", "enabled", "port", network ? "subnet" : "address"};
    char subnet[32];
    if (json_keys(json, params, fields, 4) ||
        settings_boolean(json, params, "enabled", &profile.enabled) ||
        settings_integer(json, params, "port", 1, 65535, &profile.port))
      goto done;
    if (network) {
      if (settings_string(json, params, "subnet", subnet, sizeof(subnet), true) < 0 ||
          !server_address(profile.address, subnet)) {
        const char reason[] = "wireguard_invalid_subnet";
        (void)settings_put(directory, "adapter-failure", reason, sizeof(reason)-1, 0600);
        goto done;
      }
    } else if (settings_string(json, params, "address", profile.address,
                               sizeof(profile.address), true) < 0 ||
               !csv_valid(profile.address, true, 4) || strchr(profile.address, ':'))
      goto done;
    strcpy(profile.name, "WireGuard server");
  } else if (!strcmp(action, "toggle")) {
    const char *const fields[] = {"action", "enabled"};
    if (json_keys(json, params, fields, 2) ||
        settings_boolean(json, params, "enabled", &profile.enabled))
      goto done;
  } else if (!strcmp(action, "remove") && strcmp(target, "server")) {
    const char *const fields[] = {"action"};
    if (json_keys(json, params, fields, 1))
      goto done;
    profile.enabled = false;
    remove = true;
  } else if (!strcmp(action, "peer-add") && !strcmp(target, "server")) {
    const char *const fields[] = {"action", "name", "pubkey", "allowed"};
    if (json_keys(json, params, fields, 4) || profile.count == WG_PEERS_MAX)
      goto done;
    struct wg_peer *peer = &profile.peers[profile.count];
    if (settings_string(json, params, "name", peer->name, sizeof(peer->name),
                        true) < 0 ||
        settings_string(json, params, "pubkey", peer->key, sizeof(peer->key),
                        true) < 0 ||
        !key_valid(peer->key) ||
        settings_string(json, params, "allowed", peer->allowed,
                        sizeof(peer->allowed), true) < 0 ||
        !csv_valid(peer->allowed, true, WG_PREFIXES_MAX))
      goto done;
    for (unsigned i = 0; i < profile.count; i++)
      if (!strcmp(profile.peers[i].key, peer->key))
        goto done;
    profile.count++;
  } else if (!strcmp(action, "peer-delete") && !strcmp(target, "server")) {
    const char *const fields[] = {"action", "pubkey"};
    char key[45];
    if (json_keys(json, params, fields, 2) ||
        settings_string(json, params, "pubkey", key, sizeof(key), true) < 0 ||
        !key_valid(key))
      goto done;
    bool found = false;
    for (unsigned i = 0; i < profile.count; i++)
      if (!strcmp(profile.peers[i].key, key)) {
        memmove(&profile.peers[i], &profile.peers[i + 1],
                (profile.count - i - 1) * sizeof(profile.peers[0]));
        profile.count--;
        memset(&profile.peers[profile.count], 0, sizeof(profile.peers[0]));
        found = true;
        break;
      }
    if (!found)
      goto done;
  } else
    goto done;
  if (!strcmp(target, "server") && (profile.enabled || !strcmp(action,"configure"))) {
    char list[256], *save;
    strcpy(list, profile.address);
    for (char *p = strtok_r(list, ",", &save); p; p = strtok_r(NULL, ",", &save))
      if (server_conflict(trim(p))) {
        const char reason[] = "wireguard_subnet_conflict";
        (void)settings_put(directory, "adapter-failure", reason, sizeof(reason)-1, 0600);
        goto done;
      }
  }
  if (profile.enabled &&
      !addresses_available(profile.address, interface_name(target))) {
    const char reason[] = "wireguard_address_conflict";
    (void)settings_put(directory, "adapter-failure", reason, sizeof(reason) - 1, 0600);
    goto done;
  }
  char path[128], config[WG_IMPORT_MAX + 1], metadata[4096];
  storage_path(path, sizeof(path), target, "json");
  bool existed = settings_read_file(path, metadata, sizeof(metadata)) >= 0;
  if (!mgmt_test && !existed && if_nametoindex(interface_name(target)))
    goto done;
  storage_path(path, sizeof(path), target, "conf");
  if (settings_snapshot_file(directory, "wg-conf", path))
    goto done;
  storage_path(path, sizeof(path), target, "json");
  if (settings_snapshot_file(directory, "wg-meta", path))
    goto done;
  int n = serialize_config(&profile, config, sizeof(config));
  if (n < 0 ||
      settings_put(directory, "wg-candidate", config, (size_t)n, 0600)) {
    explicit_bzero(config, sizeof(config));
    goto done;
  }
  explicit_bzero(config, sizeof(config));
  n = serialize_metadata(&profile, target, metadata, sizeof(metadata));
  if (n < 0 ||
      settings_put(directory, "wg-candidate-meta", metadata, (size_t)n, 0600) ||
      settings_put(directory, "wg-remove", remove ? "1" : "0", 1, 0600))
    goto done;
  result = 0;
done:
  explicit_bzero(&profile, sizeof(profile));
  return result;
}
static int run(const char *const arguments[]) {
  char output[1024];
  return platform_run(arguments, NULL, 0, output, sizeof(output), 5000) < 0 ? -1
                                                                            : 0;
}
static int input_rule(bool enabled, unsigned port) {
  char number[8];
  snprintf(number, sizeof(number), "%u", port);
  const char *const create[] = {"/sbin/iptables", "-w", "2", "-N",
                                "UI_WG_IN",       NULL};
  (void)run(create);
  const char *const attach[] = {"/sbin/iptables", "-w", "2",        "-C",
                                "INPUT",          "-j", "UI_WG_IN", NULL};
  const char *const insert[] = {
      "/sbin/iptables", "-w", "2", "-I", "INPUT", "1", "-j", "UI_WG_IN", NULL};
  if (run(attach) && run(insert))
    return -1;
  const char *const flush[] = {"/sbin/iptables", "-w", "2", "-F",
                               "UI_WG_IN",       NULL};
  if (run(flush))
    return -1;
  if (enabled) {
    const char *const allow[] = {"/sbin/iptables", "-w", "2",      "-A",
                                 "UI_WG_IN",       "-p", "udp",    "--dport",
                                 number,           "-j", "ACCEPT", NULL};
    if (run(allow))
      return -1;
  }
  return 0;
}
static int activate(const char *target) {
  char metadata[4096], path[128];
  struct json json;
  storage_path(path, sizeof(path), target, "json");
  bool enabled = false;
  unsigned port = 51820, mtu = 1420;
  char addresses[256] = "";
  if (settings_read_file(path, metadata, sizeof(metadata)) >= 0) {
    if (json_parse(&json, metadata, strlen(metadata)) ||
        settings_boolean(&json, 0, "enabled", &enabled) ||
        settings_integer(&json, 0, "port", 0, 65535, &port) ||
        settings_integer(&json, 0, "mtu", 576, 1500, &mtu) ||
        settings_string(&json, 0, "address", addresses, sizeof(addresses),
                        false) < 0)
      return -1;
  }
  const char *interface = interface_name(target);
  if (!enabled) {
    char cache[128], full_cache[768];
    storage_path(cache, sizeof(cache), target, "cached.conf");
    path_name(full_cache, sizeof(full_cache), cache);
    if (unlink(full_cache) && errno != ENOENT) return -1;
    const char *const remove[] = {"/usr/sbin/ip-full", "link", "delete", "dev",
                                  interface,           NULL};
    if (mgmt_test || if_nametoindex(interface))
      if (run(remove))
        return -1;
    return !strcmp(target, "server") ? input_rule(false, port) : 0;
  }
  if (mgmt_test || !if_nametoindex(interface)) {
    const char *const create[] = {
        "/usr/sbin/ip-full", "link", "add",       "dev",
        interface,           "type", "wireguard", NULL};
    if (run(create))
      return -1;
  }
  storage_path(path, sizeof(path), target, "conf");
  if (mgmt_boot_restore) {
    char cached[128], content[SETTINGS_FILE_MAX];
    storage_path(cached, sizeof(cached), target, "cached.conf");
    int length = settings_read_file(cached, content, sizeof(content));
    explicit_bzero(content, sizeof(content));
    if (length > 0) strcpy(path, cached);
    else if (length < 0 && errno != ENOENT) return -1;
  }
  char full[768];
  path_name(full, sizeof(full), path);
  const char *const configure[] = {"/usr/bin/wg", "setconf", interface, full,
                                   NULL};
  if (run(configure))
    return -1;
  if (!mgmt_test && !mgmt_boot_restore) {
    /* Cache the kernel's resolved endpoints with the confirmed generation.
     * The original profile retains its hostname. Boot never needs external
     * DNS merely to restore the interface and its configured keys.
     */
    char resolved[SETTINGS_FILE_MAX], cached[128];
    const char *const show[] = {"/usr/bin/wg", "showconf", interface, NULL};
    int length = platform_run(show, NULL, 0, resolved, sizeof(resolved), 2000);
    storage_path(cached, sizeof(cached), target, "cached.conf");
    int failed = length <= 0 || platform_write(cached, resolved, (size_t)length, 0600);
    explicit_bzero(resolved, sizeof(resolved));
    if (failed) return -1;
  }
  const char *const flush[] = {"/usr/sbin/ip-full", "address", "flush", "dev",
                               interface,           NULL};
  if (run(flush))
    return -1;
  char *save;
  for (char *address = strtok_r(addresses, ",", &save); address;
       address = strtok_r(NULL, ",", &save)) {
    const char *const add[] = {
        "/usr/sbin/ip-full", "address", "add", trim(address), "dev",
        interface, strcmp(target, "server") ? "noprefixroute" : NULL, NULL};
    if (run(add))
      return -1;
  }
  char number[8];
  snprintf(number, sizeof(number), "%u", mtu);
  const char *const up[] = {"/usr/sbin/ip-full",
                            "link",
                            "set",
                            "dev",
                            interface,
                            "mtu",
                            number,
                            "up",
                            NULL};
  if (run(up))
    return -1;
  return !strcmp(target, "server") ? input_rule(true, port) : 0;
}
static int reconcile_profile(const char *target) {
  if (!strcmp(target, "server"))
    return policy_reconcile();
  int used = policy_interface_used(interface_name(target));
  return used < 0 ? -1 : used ? policy_reconcile() : 0;
}
static bool changes_forwarding(const struct json *json, int params,
                               const char *target) {
  char action[20];
  bool enabled;
  if (!target_valid(target) || !strcmp(target, "server") ||
      settings_string(json, params, "action", action, sizeof(action), true) <
          0 ||
      strcmp(action, "import") ||
      settings_boolean(json, params, "enabled", &enabled) || enabled)
    return true;
  return wg_profile_enabled(interface_name(target)) ||
         policy_interface_used(interface_name(target)) != 0;
}

static int apply_adapter(const char *target, const char *directory,
                         bool rollback) {
  if (!target_valid(target) || ensure_directory())
    return -1;
  char conf_path[128], meta_path[128];
  storage_path(conf_path, sizeof(conf_path), target, "conf");
  storage_path(meta_path, sizeof(meta_path), target, "json");
  if (rollback) {
    if (settings_restore_file(directory, "wg-conf", conf_path) ||
        settings_restore_file(directory, "wg-meta", meta_path))
      return -1;
  } else {
    if (settings_install(directory, "wg-candidate", conf_path, 0600) ||
        settings_install(directory, "wg-candidate-meta", meta_path, 0600))
      return -1;
    char remove[8];
    if (settings_get(directory, "wg-remove", remove, sizeof(remove)) < 0)
      return -1;
    if (remove[0] == '1') {
      char a[768], b[768];
      path_name(a, sizeof(a), conf_path);
      path_name(b, sizeof(b), meta_path);
      if (unlink(a) && errno != ENOENT)
        return -1;
      if (unlink(b) && errno != ENOENT)
        return -1;
    }
  }
  if (activate(target))
    return -1;
  return reconcile_profile(target);
}
static int profile_field(const char *interface, const char *field, char *output,
                         size_t capacity) {
  const char *target = !strcmp(interface, "wg0") ? "server" : interface;
  if (!target_valid(target))
    return -1;
  char metadata[4096];
  if (read_metadata(target, metadata, sizeof(metadata)) < 0)
    return -1;
  struct json json;
  if (json_parse(&json, metadata, strlen(metadata)))
    return -1;
  return settings_string(&json, 0, field, output, capacity, false);
}
int wg_allowed_prefixes(const char *interface, char *output, size_t capacity) {
  const char *target = !strcmp(interface, "wg0") ? "server" : interface;
  if (!target_valid(target))
    return -1;
  struct wg_profile profile;
  if (load_profile(target, &profile))
    return -1;
  struct buffer buffer;
  buffer_init(&buffer, output, capacity);
  for (unsigned i = 0; i < profile.count; i++)
    if (*profile.peers[i].allowed)
      buffer_printf(&buffer, "%s%s", buffer.used ? "," : "",
                    profile.peers[i].allowed);
  explicit_bzero(&profile, sizeof(profile));
  return buffer.failed ? -1 : (int)buffer.used;
}
int wg_profile_address(const char *interface, char *output, size_t capacity) {
  return profile_field(interface, "address", output, capacity);
}
int wg_profile_dns(const char *interface, char *output, size_t capacity) {
  return profile_field(interface, "dns", output, capacity);
}
const struct settings_adapter vpn_adapters[] = {
    {"wireguard", true, read_adapter, prepare_adapter, apply_adapter,
     changes_forwarding}};
const size_t vpn_adapters_count =
    sizeof(vpn_adapters) / sizeof(vpn_adapters[0]);

bool wg_profile_enabled(const char *interface) {
  const char *target = !strcmp(interface, "wg0") ? "server" : interface;
  char metadata[4096];
  struct json json;
  bool enabled = false;
  if (!target_valid(target) ||
      read_metadata(target, metadata, sizeof(metadata)) < 0 ||
      json_parse(&json, metadata, strlen(metadata)) ||
      settings_boolean(&json, 0, "enabled", &enabled))
    return false;
  return enabled;
}

int vpn_boot_restore(void) {
  static const char *const targets[] = {"server", "wg-ui0", "wg-ui1", "wg-ui2", "wg-ui3"};
  for (unsigned i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
    char value[4096];
    char metadata_path[128];
    storage_path(metadata_path, sizeof(metadata_path), targets[i], "json");
    int length = settings_read_file(metadata_path, value, sizeof(value));
    explicit_bzero(value, sizeof(value));
    if (length < 0) {
      if (errno == ENOENT) continue;
      return -1;
    }
    if (activate(targets[i])) return -1;
  }
  return 0;
}
