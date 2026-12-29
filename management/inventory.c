/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Bounded, read-only adapters. No shell, raw hardware access or writes. */
#include "common.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

static bool observed_mac(const char *s){
  if(strlen(s)!=17)return false;
  for(unsigned i=0;i<17;i++)if(i%3==2?s[i]!=':':!isxdigit((unsigned char)s[i]))return false;
  return true;
}
static long number(const char *path) {
  char text[96], *end;
  if (read_small(path, text, sizeof(text)) <= 0)
    return -1;
  errno = 0;
  long n = strtol(text, &end, 10);
  while (*end == '\n' || *end == ' ' || *end == '\t')
    ++end;
  return errno || end == text || *end || n < 0 ? -1 : n;
}
static bool installed(const char *path) {
  char full[768];
  path_name(full, sizeof(full), path);
  struct stat st;
  return !stat(full, &st) && S_ISREG(st.st_mode) && (st.st_mode & 0111);
}
static void value(struct buffer *b, long n) {
  if (n >= 0)
    buffer_printf(b, "%ld", n);
  else
    buffer_printf(b, "null");
}
static int setting(const char *text, const char *key, char *out, size_t cap) {
  size_t k = strlen(key);
  for (const char *p = text; p && *p;) {
    const char *end = strchr(p, '\n');
    size_t len = end ? (size_t)(end - p) : strlen(p);
    if (len > k && !memcmp(p, key, k) && p[k] == '=') {
      size_t n = len - k - 1;
      if (n >= cap || memchr(p + k + 1, '\r', n))
        return -1;
      memcpy(out, p + k + 1, n);
      out[n] = 0;
      return 0;
    }
    p = end ? end + 1 : NULL;
  }
  return -1;
}
static void radio(struct buffer *b, const char *iface, const char *path,
                  const struct json *edit, const char *key) {
  char config[4096], ssid[33] = "", keymgmt[128] = "", channel[8] = "",
                     width[8] = "";
  bool readable = read_small(path, config, sizeof(config)) > 0;
  if (readable) {

    (void)setting(config, "wpa_key_mgmt", keymgmt, sizeof(keymgmt));
    (void)setting(config, "channel", channel, sizeof(channel));
    (void)setting(config, "vht_oper_chwidth", width, sizeof(width));
  }
  /* Configuration files may contain a PSK; never retain/return their contents.
   */
  explicit_bzero(config, sizeof(config));
  char statepath[96];
  snprintf(statepath, sizeof(statepath), "/sys/class/net/%s/carrier", iface);
  long carrier = number(statepath);
  buffer_printf(b, "{\"interface\":");
  buffer_string(b, iface);
  buffer_printf(b,
                ",\"configured\":%s,\"carrier\":", readable ? "true" : "false");
  if (carrier < 0)
    buffer_printf(b, "null");
  else
    buffer_printf(b, "%s", carrier ? "true" : "false");
  buffer_printf(b, ",\"ssid\":");
  /* The public boot metadata can predate persisted hostapd settings. */
  if (edit && json_string(edit, json_get(edit, 0, key), ssid, sizeof(ssid)) > 0)
    buffer_string(b, ssid);
  else
    buffer_printf(b, "null");
  buffer_printf(b, ",\"security\":");
  if (*keymgmt)
    buffer_string(b, strstr(keymgmt, "SAE")
                         ? (strstr(keymgmt, "WPA-PSK") ? "mixed" : "wpa3")
                         : "wpa2");
  else
    buffer_printf(b, "null");
  buffer_printf(b, ",\"channel\":");
  if (*channel)
    buffer_string(b, channel);
  else
    buffer_printf(b, "null");
  buffer_printf(b, ",\"width_mhz\":");
  /* Only a configured VHT width of 1 establishes 80 MHz. HT coexistence may
   * narrow other widths, so do not invent an observed width from config. */
  buffer_printf(b,"null");
  buffer_printf(b, ",\"configured_width_mhz\":");
  if(!strcmp(width,"1"))buffer_printf(b,"80");else buffer_printf(b,"null");
  buffer_printf(b, ",\"bssid\":");
  snprintf(statepath,sizeof(statepath),"/sys/class/net/%s/address",iface);
  char mac[32];int length=read_small(statepath,mac,sizeof(mac));
  if(length>0){mac[strcspn(mac,"\n")]=0;if(observed_mac(mac))buffer_string(b,mac);else buffer_printf(b,"null");}
  else buffer_printf(b,"null");
  buffer_printf(b, ",\"observed_station_stats\":false}");
}
static unsigned long long be(const unsigned char *p, unsigned n) {
  unsigned long long v = 0;
  while (n--)
    v = (v << 8) | *p++;
  return v;
}
#define DEVICE_LIMIT 32
struct observed_device {
  unsigned char mac[6];
  char ip[INET_ADDRSTRLEN], alternate[INET_ADDRSTRLEN], name[21], medium[IFNAMSIZ];
  unsigned zone;
  bool neighbor;
};
static struct observed_device *device_slot(struct observed_device *items,
                                           unsigned *count, unsigned zone,
                                           const unsigned char mac[6]) {
  for (unsigned i = 0; i < *count; i++)
    if (!memcmp(items[i].mac, mac, 6))
      return items + i;
  if (*count == DEVICE_LIMIT)
    return NULL;
  struct observed_device *item = items + (*count)++;
  item->zone = zone;
  memcpy(item->mac, mac, 6);
  return item;
}
static void devices(struct buffer *output) {
  static const char *const zones[] = {"home", "iot", "guest"};
  static const char *const bridges[] = {"br0", "br-iot", "br-guest"};
  static const char *const files[] = {"/var/lib/misc/udhcpd.leases",
                                      "/var/lib/misc/udhcpd-iot.leases",
                                      "/var/lib/misc/udhcpd-guest.leases"};
  struct observed_device items[DEVICE_LIMIT] = {0};
  unsigned count = 0;
  bool available = false, truncated = false;
  /* Neighbors include statically addressed Ethernet clients that never get a
   * DHCP lease. Restrict observations to our LAN bridges, excluding WAN/VPN. */
  char arp[16384];
  if (read_small("/proc/net/arp", arp, sizeof(arp)) > 0) {
    available = true;
    char *save;
    for (char *line = strtok_r(arp, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
      char ip[16], mac[18], mask[32], iface[IFNAMSIZ];
      unsigned type, flags, octets[6];
      struct in_addr address;
      if (sscanf(line, "%15s %x %x %17s %31s %15s", ip, &type, &flags, mac,
                 mask, iface) != 6 ||
          type != 1 || !(flags & 2) || inet_pton(AF_INET, ip, &address) != 1 ||
          sscanf(mac, "%2x:%2x:%2x:%2x:%2x:%2x", octets, octets + 1, octets + 2,
                 octets + 3, octets + 4, octets + 5) != 6)
        continue;
      unsigned char bytes[6];
      for (unsigned i = 0; i < 6; i++)
        bytes[i] = (unsigned char)octets[i];
      if ((bytes[0] & 1) || !memcmp(bytes, "\0\0\0\0\0\0", 6))
        continue;
      for (unsigned zone = 0; zone < 3; zone++) {
        if (strcmp(iface, bridges[zone]))
          continue;
        struct observed_device *item = device_slot(items, &count, zone, bytes);
        if (!item) {
          truncated = true;
          continue;
        }
        if (item->zone != zone) { truncated = true; continue; }
        if (!item->neighbor) {
          strcpy(item->ip, ip);
          item->neighbor = true;
        } else if (strcmp(item->ip, ip)) {
          if (*item->alternate && strcmp(item->alternate, ip)) truncated = true;
          else strcpy(item->alternate, ip);
        }
      }
    }
  }
  for (unsigned zone = 0; zone < 3; zone++) {
    unsigned char data[8 + 36 * 256 + 1];
    int fd = fixed_open(files[zone], O_RDONLY | O_NONBLOCK, 0);
    ssize_t length = fd >= 0 ? read(fd, data, sizeof(data)) : -1;
    close_fd(&fd);
    if (length < 8 || length == sizeof(data) || (length - 8) % 36)
      continue;
    available = true;
    uint64_t written = be(data, 8), now = (uint64_t)time(NULL);
    for (size_t offset = 8; offset + 36 <= (size_t)length; offset += 36) {
      const unsigned char *lease = data + offset;
      uint64_t remaining = be(lease, 4);
      if (!remaining || (now >= written && now - written >= remaining) ||
          (lease[8] & 1) || !memcmp(lease + 8, "\0\0\0\0\0\0", 6))
        continue;
      struct observed_device *item =
          device_slot(items, &count, zone, lease + 8);
      if (!item) {
        truncated = true;
        continue;
      }
      char leased[INET_ADDRSTRLEN];
      if (item->zone != zone ||
          !inet_ntop(AF_INET, lease + 4, leased, sizeof(leased))) continue;
      /* Prefer an observed DHCP address over its alias regardless of ARP
       * order. A stale lease alone cannot replace a live neighbor. */
      if (!item->neighbor) strcpy(item->ip, leased);
      else if (!strcmp(leased, item->alternate)) {
        strcpy(item->alternate, item->ip);
        strcpy(item->ip, leased);
      }
      memcpy(item->name, lease + 14, 20);
      for (unsigned i = 0; i < 20 && item->name[i]; i++)
        if ((unsigned char)item->name[i] < 32 ||
            (unsigned char)item->name[i] > 126)
          item->name[i] = '?';
    }
  }
  buffer_printf(
      output,
      "{\"source\":\"lan_neighbors_and_udhcpd\",\"available\":%s,\"items\":[",
      available ? "true" : "false");
  for (unsigned i = 0; i < count; i++) {
    struct observed_device *item = items + i;
    char path[160], mac[18];
    unsigned char fdb[16 * 256];
    snprintf(path, sizeof(path), "/sys/class/net/%s/brforward",
             bridges[item->zone]);
    int fd = fixed_open(path, O_RDONLY | O_NONBLOCK, 0);
    ssize_t length = fd >= 0 ? read(fd, fdb, sizeof(fdb)) : -1;
    close_fd(&fd);
    bool known = length >= 0 && length < (ssize_t)sizeof(fdb) && length % 16 == 0, active = false;
    unsigned port = 0;
    for (ssize_t off = 0; off + 16 <= length; off += 16)
      if (!fdb[off + 7] && !memcmp(fdb + off, item->mac, 6)) {
        active = true;
        port = fdb[off + 6] | ((unsigned)fdb[off + 12] << 8);
        break;
      }
    snprintf(path, sizeof(path), "/sys/class/net/%s/brif", bridges[item->zone]);
    char directory_path[768];
    path_name(directory_path, sizeof(directory_path), path);
    DIR *directory = active ? opendir(directory_path) : NULL;
    struct dirent *entry;
    while (directory && (entry = readdir(directory))) {
      if (entry->d_name[0] == '.' || strlen(entry->d_name) >= IFNAMSIZ)
        continue;
      snprintf(path, sizeof(path), "/sys/class/net/%s/brif/%.*s/port_no",
               bridges[item->zone], IFNAMSIZ - 1, entry->d_name);
      char value[32];
      if (read_small(path, value, sizeof(value)) > 0 &&
          strtoul(value, NULL, 0) == port) {
        strcpy(item->medium, entry->d_name);
        break;
      }
    }
    if (directory)
      closedir(directory);
    snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", item->mac[0],
             item->mac[1], item->mac[2], item->mac[3], item->mac[4],
             item->mac[5]);
    buffer_printf(output, "%s{\"id\":", i ? "," : "");
    buffer_string(output, mac);
    buffer_printf(output, ",\"mac\":");
    buffer_string(output, mac);
    buffer_printf(output, ",\"ip\":");
    buffer_string(output, item->ip);
    if (*item->alternate) {
      buffer_printf(output, ",\"alternateIp\":");
      buffer_string(output, item->alternate);
    }
    buffer_printf(output, ",\"name\":");
    buffer_string(output, *item->name ? item->name : item->ip);
    buffer_printf(output, ",\"status\":");
    buffer_string(output, active           ? "online"
                          : item->neighbor ? "neighbor cached"
                                           : "lease recorded");
    buffer_printf(output, ",\"medium\":");
    buffer_string(output, *item->medium ? item->medium : "link unknown");
    buffer_printf(output, ",\"current\":%s,\"zone\":",
                  active ? "true" : known ? "false" : "null");
    buffer_string(output, zones[item->zone]);
    buffer_printf(output, ",\"policy_verified\":false}");
  }
  buffer_printf(output, "],\"truncated\":%s}", truncated ? "true" : "false");
}

/* These are read-only kernel interfaces. Missing providers stay null. */
static void text_value(struct buffer *b, const char *path) {
  char text[256];
  int n=read_small(path,text,sizeof(text));
  if(n<=0){buffer_printf(b,"null");return;}
  while(n>0 && (text[n-1]=='\n'||!text[n-1]))text[--n]=0;
  buffer_string(b,text);
}
static void hardware_inventory(struct buffer *b) {
  struct utsname u;
  buffer_printf(b,",\"system\":{\"kernel\":");
  if(!uname(&u))buffer_string(b,u.release);else buffer_printf(b,"null");
  buffer_printf(b,",\"architecture\":");
  if(!uname(&u))buffer_string(b,u.machine);else buffer_printf(b,"null");
  buffer_printf(b,",\"board\":");text_value(b,"/proc/device-tree/model");
  buffer_printf(b,",\"compatible\":");text_value(b,"/proc/device-tree/compatible");
  buffer_printf(b,",\"ports\":[");
  char mapping[4096];bool first=true;
  if(read_small("/proc/rtl8686gmac/dev_port_mapping",mapping,sizeof(mapping))>0){
    for(char *line=mapping;line&&*line;){
      unsigned port;char name[IFNAMSIZ],extra;
      char *next=strchr(line,'\n');if(next)*next++=0;
      if(sscanf(line,"port%u -> %15s %c",&port,name,&extra)==2&&port<32&&
         !name[strspn(name,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")]){
        buffer_printf(b,"%s{\"interface\":",first?"":",");buffer_string(b,name);
        buffer_printf(b,",\"switch_port\":%u}",port);first=false;
      }
      line=next;
    }
  }
  buffer_printf(b,"],\"mtd\":[");first=true;
  for(unsigned i=0;i<16;i++){
    char path[96],name[64];
    snprintf(path,sizeof(path),"/sys/class/mtd/mtd%u/name",i);
    int n=read_small(path,name,sizeof(name));if(n<=0)continue;
    name[strcspn(name,"\n")]=0;
    /* UBI volume emulations are not physical flash partitions. */
    if(!strcmp(name,"kernel")||!strcmp(name,"rootdata"))continue;
    snprintf(path,sizeof(path),"/sys/class/mtd/mtd%u/size",i);
    long size=number(path);if(size<0)continue;
    buffer_printf(b,"%s{\"name\":",first?"":",");buffer_string(b,name);
    buffer_printf(b,",\"bytes\":%ld}",size);first=false;
  }
  buffer_printf(b,"],\"leds\":[");
  char directory[768];path_name(directory,sizeof(directory),"/sys/class/leds");
  DIR *dir=opendir(directory);struct dirent *entry;first=true;unsigned count=0;
  while(dir&&(entry=readdir(dir))&&count<16){
    if(entry->d_name[0]=='.'||strlen(entry->d_name)>63)continue;
    char path[128];snprintf(path,sizeof(path),"/sys/class/leds/%.63s/brightness",entry->d_name);
    long level=number(path);if(level<0)continue;
    buffer_printf(b,"%s{\"name\":",first?"":",");buffer_string(b,entry->d_name);
    buffer_printf(b,",\"brightness\":%ld}",level);first=false;count++;
  }
  if(dir)closedir(dir);
  buffer_printf(b,"],\"bsses\":[");first=true;
  const char *const ifaces[]={"wlan1","wlan0","wlan1-vap0","wlan0-iot","wlan1-vap1","wlan0-guest"};
  const char *const zones[]={"home","iot","guest"};
  for(unsigned i=0;i<6;i++){
    char path[128],mac[32];snprintf(path,sizeof(path),"/sys/class/net/%s/address",ifaces[i]);
    if(read_small(path,mac,sizeof(mac))<=0)continue;
    mac[strcspn(mac,"\n")]=0;if(!observed_mac(mac))continue;
    snprintf(path,sizeof(path),"/sys/class/net/%s/carrier",ifaces[i]);long carrier=number(path);
    buffer_printf(b,"%s{\"zone\":\"%s\",\"band\":\"%s\",\"interface\":\"%s\",\"bssid\":",first?"":",",zones[i/2],i%2?"5 GHz":"2.4 GHz",ifaces[i]);buffer_string(b,mac);
    buffer_printf(b,",\"carrier\":%s}",carrier<0?"null":carrier?"true":"false");first=false;
  }
  buffer_printf(b,"]},\"flow_counters\":{");
  unsigned flows,cache1,cache2;char counters[1024];
  int n=read_small("/proc/fc/hw_dump/flow_statistic",counters,sizeof(counters));
  char *line=n>0?strstr(counters,"Hw flow (dram) usage:"):NULL;
  buffer_printf(b,"\"hardware_flows\":");
  if(line&&sscanf(line,"Hw flow (dram) usage: %u",&flows)==1)buffer_printf(b,"%u",flows);else buffer_printf(b,"null");
  line=n>0?strstr(counters,"Hw cache usage:"):NULL;
  buffer_printf(b,",\"cache_entries\":");
  if(line&&sscanf(line,"Hw cache usage: 1st cache: %u  2nd cache: %u",&cache1,&cache2)==2)buffer_printf(b,"%llu",(unsigned long long)cache1+cache2);else buffer_printf(b,"null");
  buffer_printf(b,"}");
}

int inventory_json(char *out, size_t cap) {
  struct buffer b;
  buffer_init(&b, out, cap);
  char editing[1024];
  struct json edit;
  bool editable =
      read_small(RUNTIME "/wifi-status.json", editing, sizeof(editing)) > 0 &&
      !json_parse(&edit, editing, strlen(editing)) && edit.t[0].type == '{' &&
      json_get(&edit, 0, "available") >= 0 &&
      !strncmp(editing + edit.t[json_get(&edit, 0, "available")].start, "true",
               4);
  buffer_printf(
      &b, "{\"trial\":%s,\"read_only\":false,\"persistent_storage\":%s,"
          "\"reason\":\"Explicit confirmation required.\",\"wifi\":{\"home\":{\"band2\":",
          persistent_configuration() ? "false" : "true",
          persistent_configuration() ? "true" : "false");
  radio(&b, "wlan1", "/etc/router-mgmt/radio2.conf", editable ? &edit : NULL, "ssid2");
  buffer_printf(&b, ",\"band5\":");
  radio(&b, "wlan0", "/etc/router-mgmt/radio5.conf", editable ? &edit : NULL, "ssid5");
  buffer_printf(&b, "},\"multi_bss_capacity\":null,\"isolated_zones_verified\":"
                    "false},\"devices\":");
  devices(&b);
  buffer_printf(&b, ",\"conntrack\":{\"count\":");
  value(&b, number("/proc/sys/net/netfilter/nf_conntrack_count"));
  buffer_printf(&b, ",\"maximum\":");
  value(&b, number("/proc/sys/net/netfilter/nf_conntrack_max"));
  char mode[1024];
  long fc = -1;
  if (read_small("/proc/fc/ctrl/hwnat", mode, sizeof(mode)) > 0 &&
      mode[0] >= '0' && mode[0] <= '5' && mode[1] == ':')
    fc = mode[0] - '0';
  buffer_printf(&b, "},\"offload\":{\"mode\":");
  value(&b, fc);
  buffer_printf(&b, ",\"safe_invalidation_verified\":false},\"packages\":{");
  const char *const names[] = {"wireguard", "tailscale", "traffic_control",
                               "ntp"};
  const char *const paths[] = {"/usr/bin/wg", "/usr/sbin/tailscaled",
                               "/sbin/tc", "/usr/sbin/ntpd"};
  for (unsigned i = 0; i < 4; ++i)
    buffer_printf(&b, "%s\"%s\":%s", i ? "," : "", names[i],
                  installed(paths[i]) ? "true" : "false");
  buffer_printf(&b, "},\"services\":[");
  char pids[512];
  bool first = true;
  if (read_small(RUNTIME "/pids", pids, sizeof(pids)) > 0) {
    char *save, *line = strtok_r(pids, "\n", &save);
    while (line) {
      char role[24], end;
      long pid;
      if (sscanf(line, "%23s %ld %c", role, &pid, &end) == 2 && pid > 0) {
        bool known = false;
        for (unsigned i = 0; i < ROLES; ++i)
          if (!strcmp(role, role_names[i]))
            known = true;
        if (known) {
          buffer_printf(&b, "%s{\"name\":", first ? "" : ",");
          first = false;
          buffer_string(&b, role);
          buffer_printf(
              &b, ",\"status\":\"running\",\"pid\":%ld,\"pss_kib\":null}", pid);
        }
      }
      line = strtok_r(NULL, "\n", &save);
    }
  }
  buffer_printf(&b,
                "],\"ssh\":{\"lease_adapter\":true},\"logs\":{\"available\":"
                "true,\"paging\":true},\"supervision\":true,\"network_options\":{\"dhcp6Modes\":true,\"clientLinks\":true},\"diagnostics\":{\"available\":true},"
                "\"wireguard\":{\"adapter\":true},\"tailscale\":{\"adapter\":"
                "true},\"wifi_edit\":%s,\"operations\":%s}",
                editable ? editing : "{\"available\":false}",
                "[\"settings.read\",\"settings.apply\",\"settings.confirm\","
                "\"settings.revert\",\"tailscale.login\"]");
  if(!b.failed){b.used--;b.s[b.used]=0;hardware_inventory(&b);buffer_printf(&b,"}");}
  return b.failed ? -1 : (int)b.used;
}
