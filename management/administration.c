/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "administration.h"
#include "../gpio/protocol.h"
#include "platform.h"
#include <arpa/inet.h>
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <openssl/evp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define ADMIN_DIRECTORY RUNTIME "/mgmtd/administration"
static int run(const char *const argv[]) {
  char output[2048];
  return platform_run(argv, NULL, 0, output, sizeof(output), 1500) < 0 ? -1 : 0;
}
static int directory(void) {
  char path[768];
  path_name(path, sizeof(path), ADMIN_DIRECTORY);
  if (mkdir(path, 0700) && errno != EEXIST)
    return -1;
  int fd = fixed_open(ADMIN_DIRECTORY, O_RDONLY | O_DIRECTORY, 0);
  struct stat st;
  bool good = fd >= 0 && !fstat(fd, &st) &&
              st.st_uid == (mgmt_test ? geteuid() : 0) && !(st.st_mode & 0077);
  close_fd(&fd);
  return good ? 0 : -1;
}
static int read_or(const char *path, const char *fallback, char *out,
                   size_t cap) {
  int n = settings_read_file(path, out, cap);
  if (n >= 0)
    return n;
  if (strlen(fallback) >= cap)
    return -1;
  strcpy(out, fallback);
  return (int)strlen(out);
}
static int gpio_reload(void) {
  if (mgmt_test)
    return 0;
  int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  struct sockaddr_un address = {.sun_family = AF_UNIX};
  path_name(address.sun_path, sizeof(address.sun_path), GPIO_SOCKET);
  struct timeval timeout = {.tv_sec = 1};
  struct gpio_msg message = gpio_message(GPIO_RELOAD);
  if (fd < 0 ||
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
      connect(fd, (struct sockaddr *)&address, sizeof(address)) ||
      send(fd, &message, sizeof(message), MSG_NOSIGNAL) != sizeof(message) ||
      recv(fd, &message, sizeof(message), 0) != sizeof(message) ||
      message.status) {
    close_fd(&fd);
    return -1;
  }
  close_fd(&fd);
  return 0;
}
static int recovery_read(const char *target, char *out, size_t cap) {
  if (strcmp(target, "router")) return -1;
  int n = snprintf(out, cap, "{\"seconds\":%u}", confirmation_seconds());
  return n < 0 || (size_t)n >= cap ? -1 : n;
}
static int recovery_prepare(const struct json *j,int params,const char *target,const char *tx) {
  const char *const keys[]={"seconds"};
  unsigned seconds;
  if (strcmp(target,"router") || json_keys(j,params,keys,1) ||
      settings_integer(j,params,"seconds",0,MGMT_CONFIRM_MAX,&seconds) ||
      (seconds && seconds < MGMT_CONFIRM_MIN)) return -1;
  char data[16];
  int n=snprintf(data,sizeof(data),"%u\n",seconds);
  return settings_snapshot_file(tx,"confirmation-old",CONFIRM_POLICY) ||
         settings_put(tx,"confirmation-new",data,n,0600);
}
static int recovery_apply(const char *target,const char *tx,bool rollback) {
  if(strcmp(target,"router")) return -1;
  return rollback ? settings_restore_file(tx,"confirmation-old",CONFIRM_POLICY) :
                    settings_install(tx,"confirmation-new",CONFIRM_POLICY,0644);
}
static int system_read(const char *target, char *out, size_t cap) {
  if (strcmp(target, "router"))
    return -1;
  char hostname[256], config[512], ntp[254] = "pool.ntp.org",
                                   timezone[40] = "UTC";
  bool enabled = true;
  if (settings_read_file("/etc/hostname", hostname, sizeof(hostname)) < 0 &&
      read_small("/proc/sys/kernel/hostname", hostname, sizeof(hostname)) < 0)
    strcpy(hostname, "router");
  hostname[strcspn(hostname, "\r\n")] = 0;
  if (settings_read_file("/etc/ntp-management.conf", config, sizeof(config)) >=
      0) {
    char *newline = strchr(config, '\n');
    if (!newline)
      return -1;
    *newline++ = 0;
    if (strcmp(config, "0") && strcmp(config, "1"))
      return -1;
    enabled = config[0] == '1';
    newline[strcspn(newline, "\r\n")] = 0;
    if (strlen(newline) >= sizeof(ntp) ||
        (!settings_hostname(newline) && !settings_ipv4(newline) &&
         !settings_ipv6(newline)))
      return -1;
    strcpy(ntp, newline);
  }
  if (settings_read_file("/etc/timezone", config, sizeof(config)) >= 0) {
    config[strcspn(config, "\r\n")] = 0;
    const char *const choices[] = {"UTC", "Asia/Kolkata", "Europe/London"};
    if (!settings_enum(config, choices, 3))
      return -1;
    strcpy(timezone, config);
  }
  struct buffer buffer;
  buffer_init(&buffer, out, cap);
  buffer_printf(&buffer, "{\"hostname\":");
  buffer_string(&buffer, hostname);
  buffer_printf(&buffer, ",\"ntpHost\":");
  buffer_string(&buffer, ntp);
  buffer_printf(&buffer,
                ",\"ntp\":%s,\"timezone\":", enabled ? "true" : "false");
  buffer_string(&buffer, timezone);
  buffer_printf(&buffer, "}");
  return buffer.failed ? -1 : (int)buffer.used;
}

static int system_prepare(const struct json *json, int params,
                          const char *target, const char *transaction) {
  const char *const fields[] = {"hostname", "ntpHost", "ntp", "timezone"};
  const char *const timezones[] = {"UTC", "Asia/Kolkata", "Europe/London"};
  char hostname[64], ntp[254], timezone[40], candidate[1024], old[1024],
      old_hostname[256];
  bool enabled;
  if (strcmp(target, "router") || directory() ||
      json_keys(json, params, fields, 4) ||
      settings_string(json, params, "hostname", hostname, sizeof(hostname),
                      true) < 0 ||
      !settings_hostname(hostname) || strchr(hostname, '.') ||
      settings_string(json, params, "ntpHost", ntp, sizeof(ntp), true) < 0 ||
      (!settings_hostname(ntp) && !settings_ipv4(ntp) && !settings_ipv6(ntp)) ||
      settings_boolean(json, params, "ntp", &enabled) ||
      settings_string(json, params, "timezone", timezone, sizeof(timezone),
                      true) < 0 ||
      !settings_enum(timezone, timezones, 3) ||
      system_read(target, old, sizeof(old)) < 0 ||
      settings_copy_json(json, params, candidate, sizeof(candidate)) < 0)
    return -1;
  struct json previous;
  if (settings_read_file("/etc/hostname", old_hostname, sizeof(old_hostname)) <
          0 &&
      (json_parse(&previous, old, strlen(old)) ||
       settings_string(&previous, 0, "hostname", old_hostname,
                       sizeof(old_hostname), true) < 0))
    return -1;
  char ntp_config[300];
  int size = snprintf(ntp_config, sizeof(ntp_config), "%s\n%s\n",
                      enabled ? "1" : "0", ntp);
  return settings_put(transaction, "system-old", old, strlen(old), 0600) ||
         settings_put(transaction, "system-new", candidate, strlen(candidate),
                      0600) ||
         settings_put(transaction, "hostname-new", hostname, strlen(hostname),
                      0644) ||
         settings_put(transaction, "ntp-new", ntp_config, (size_t)size, 0600) ||
         settings_put(transaction, "timezone-new", timezone, strlen(timezone),
                      0644) ||
         settings_put(transaction, "hostname-old-normalized", old_hostname,
                      strlen(old_hostname), 0644) ||
         settings_snapshot_file(transaction, "ntp-old",
                                "/etc/ntp-management.conf") ||
         settings_snapshot_file(transaction, "timezone-old", "/etc/timezone");
}
static int system_apply(const char *target, const char *transaction,
                        bool rollback) {
  if (strcmp(target, "router"))
    return -1;
  const char *const stop_helper[] = {"/bin/s6-svc", "-d",
                                     "/run/service/system-apply", NULL};
  const char *const wait_helper[] = {
      "/bin/s6-svwait", "-d", "-t", "2000", "/run/service/system-apply", NULL};
  char helper_output[64];
  if (run(stop_helper) || platform_run(wait_helper, NULL, 0, helper_output,
                                       sizeof(helper_output), 2500) < 0)
    return -1;
  if (rollback) {
    if (settings_install(transaction, "hostname-old-normalized",
                         "/etc/hostname", 0644) ||
        settings_restore_file(transaction, "ntp-old",
                              "/etc/ntp-management.conf") ||
        settings_restore_file(transaction, "timezone-old", "/etc/timezone") ||
        settings_install(transaction, "system-old",
                         ADMIN_DIRECTORY "/system.json", 0600))
      return -1;
  } else if (settings_install(transaction, "hostname-new", "/etc/hostname",
                              0644) ||
             settings_install(transaction, "ntp-new",
                              "/etc/ntp-management.conf", 0600) ||
             settings_install(transaction, "timezone-new", "/etc/timezone",
                              0644) ||
             settings_install(transaction, "system-new",
                              ADMIN_DIRECTORY "/system.json", 0600))
    return -1;
  unsigned char random[16];
  char token[33];
  if (random_bytes(random, sizeof(random)))
    return -1;
  hex_encode(random, sizeof(random), token);
  if (platform_write(ADMIN_DIRECTORY "/system-request", token, strlen(token),
                     0600))
    return -1;
  const char *const apply[] = {"/bin/s6-svc", "-o", "/run/service/system-apply",
                               NULL};
  if (run(apply))
    return -1;
  if (mgmt_test)
    return 0;
  char desired[64], actual[64], result[64];
  if (settings_read_file("/etc/hostname", desired, sizeof(desired)) < 0)
    return -1;
  desired[strcspn(desired, "\r\n")] = 0;
  for (unsigned attempt = 0; attempt < 80; attempt++) {
    if (settings_read_file(ADMIN_DIRECTORY "/system-result", result,
                           sizeof(result)) >= 0 &&
        !strcmp(token, result) &&
        read_small("/proc/sys/kernel/hostname", actual, sizeof(actual)) >= 0) {
      actual[strcspn(actual, "\r\n")] = 0;
      if (!strcmp(desired, actual))
        return 0;
    }
    struct timespec delay = {.tv_nsec = 50000000};
    nanosleep(&delay, NULL);
  }
  return -1;
}

static int leds_read(const char *target, char *out, size_t cap) {
  if (strcmp(target, "router"))
    return -1;
  return read_or(ADMIN_DIRECTORY "/leds.json",
                 "{\"ledMode\":\"normal\",\"buttonMode\":\"disabled\"}", out,
                 cap);
}
static int leds_prepare(const struct json *json, int params, const char *target,
                        const char *transaction) {
  const char *const fields[] = {"ledMode", "buttonMode"};
  const char *const modes[] = {"normal", "dark", "identify", "breathing"};
  char mode[20], button[20], config[8192], candidate[1024], output[8192],
      old[1024];
  if (strcmp(target, "router") || directory() ||
      json_keys(json, params, fields, 2) ||
      settings_string(json, params, "ledMode", mode, sizeof(mode), true) < 0 ||
      !settings_enum(mode, modes, 4) ||
      settings_string(json, params, "buttonMode", button, sizeof(button),
                      true) < 0 ||
      strcmp(button, "disabled") ||
      settings_read_file("/etc/phoebus/gpio.conf", config, sizeof(config)) <
          0 ||
      leds_read(target, old, sizeof(old)) < 0 ||
      settings_copy_json(json, params, candidate, sizeof(candidate)) < 0)
    return -1;
  struct buffer buffer;
  buffer_init(&buffer, output, sizeof(output));
  bool added = false;
  char *save;
  for (char *line = strtok_r(config, "\n", &save); line;
       line = strtok_r(NULL, "\n", &save)) {
    if (!strncmp(line, "mode", 4) && (line[4] == ' ' || line[4] == '='))
      continue;
    buffer_printf(&buffer, "%s\n", line);
    if (!strcmp(line, "[general]")) {
      buffer_printf(&buffer, "mode = %s\n", mode);
      added = true;
    }
  }
  if (buffer.failed || !added)
    return -1;
  return settings_snapshot_file(transaction, "leds-old-conf",
                                "/etc/phoebus/gpio.conf") ||
         settings_put(transaction, "leds-old", old, strlen(old), 0600) ||
         settings_put(transaction, "leds-new", candidate, strlen(candidate),
                      0600) ||
         settings_put(transaction, "leds-new-conf", output, buffer.used, 0600);
}
static int leds_apply(const char *target, const char *transaction,
                      bool rollback) {
  if (strcmp(target, "router"))
    return -1;
  if (rollback) {
    if (settings_restore_file(transaction, "leds-old-conf",
                              "/etc/phoebus/gpio.conf") ||
        settings_install(transaction, "leds-old", ADMIN_DIRECTORY "/leds.json",
                         0600))
      return -1;
  } else if (settings_install(transaction, "leds-new-conf",
                              "/etc/phoebus/gpio.conf", 0600) ||
             settings_install(transaction, "leds-new",
                              ADMIN_DIRECTORY "/leds.json", 0600))
    return -1;
  return gpio_reload();
}
static const char *const services[] = {"ntpd", "kmsg-relay", "gpio-daemon"};
static bool service_valid(const char *target) {
  return settings_enum(target, services, 3);
}
static int service_read(const char *target, char *out, size_t cap) {
  if (!service_valid(target))
    return -1;
  char path[192];
  snprintf(path, sizeof(path), ADMIN_DIRECTORY "/service-%s.json", target);
  if (!strcmp(target, "ntpd")) {
    char config[512];
    if (read_or("/etc/ntp-management.conf", "1\npool.ntp.org\n", config,
                sizeof(config)) < 0)
      return -1;
    int n = snprintf(out, cap, "{\"enabled\":%s}",
                     config[0] == '1' ? "true" : "false");
    return n < 0 || (size_t)n >= cap ? -1 : n;
  }
  return read_or(path, "{\"enabled\":true}", out, cap);
}
static int service_prepare(const struct json *json, int params,
                           const char *target, const char *transaction) {
  const char *const fields[] = {"enabled"};
  char candidate[64], previous[64];
  bool enabled;
  if (!service_valid(target) || directory() ||
      json_keys(json, params, fields, 1) ||
      settings_boolean(json, params, "enabled", &enabled) ||
      settings_copy_json(json, params, candidate, sizeof(candidate)) < 0 ||
      service_read(target, previous, sizeof(previous)) < 0)
    return -1;
  if (!strcmp(target, "ntpd") &&
      settings_snapshot_file(transaction, "service-ntp-old",
                             "/etc/ntp-management.conf"))
    return -1;
  return settings_put(transaction, "service-new", candidate, strlen(candidate),
                      0600) ||
         settings_put(transaction, "service-old", previous, strlen(previous),
                      0600);
}
static int service_apply(const char *target, const char *transaction,
                         bool rollback) {
  char value[64], path[192], name[192];
  struct json json;
  bool enabled;
  if (!service_valid(target) ||
      settings_get(transaction, rollback ? "service-old" : "service-new", value,
                   sizeof(value)) < 0 ||
      json_parse(&json, value, strlen(value)) ||
      settings_boolean(&json, 0, "enabled", &enabled))
    return -1;
  if (!strcmp(target, "ntpd")) {
    char config[512];
    if (rollback) {
      if (settings_restore_file(transaction, "service-ntp-old",
                                "/etc/ntp-management.conf"))
        return -1;
    } else {
      if (read_or("/etc/ntp-management.conf", "1\npool.ntp.org\n", config,
                  sizeof(config)) < 0)
        return -1;
      config[0] = enabled ? '1' : '0';
      if (platform_write("/etc/ntp-management.conf", config, strlen(config),
                         0600))
        return -1;
    }
  }
  snprintf(path, sizeof(path), "/run/service/%s", target);
  const char *const change[] = {"/bin/s6-svc", enabled ? "-u" : "-d", path,
                                NULL};
  if (run(change))
    return -1;
  snprintf(name, sizeof(name), ADMIN_DIRECTORY "/service-%s.json", target);
  return platform_write(name, value, strlen(value), 0600);
}

static bool lease_target(const char *target) {
  return strlen(target) == 10 && !memcmp(target, "ssh-lease", 9) &&
         target[9] >= '0' && target[9] <= '3';
}
static void lease_path(char *output, size_t capacity, const char *target,
                       const char *name) {
  if (!strcmp(name, "keys/authorized_keys"))
    snprintf(output, capacity, "/run/router-%s/authorized_keys", target);
  else
    snprintf(output, capacity, ADMIN_DIRECTORY "/%s/%s", target, name);
}
static int lease_directory(const char *target) {
  char path[256], full[768];
  if (directory() || !lease_target(target))
    return -1;
  snprintf(path, sizeof(path), ADMIN_DIRECTORY "/%s", target);
  path_name(full, sizeof(full), path);
  if (mkdir(full, 0700) && errno != EEXIST)
    return -1;
  snprintf(path, sizeof(path), "/run/router-%s", target);
  path_name(full, sizeof(full), path);
  if (mkdir(full, 0755) && errno != EEXIST)
    return -1;
  int fd = fixed_open(path, O_RDONLY | O_DIRECTORY, 0);
  struct stat st;
  bool safe = fd >= 0 && !fstat(fd, &st) &&
              st.st_uid == (mgmt_test ? geteuid() : 0) && !(st.st_mode & 0022);
  close_fd(&fd);
  return safe ? 0 : -1;
}
static int lease_read(const char *target, char *out, size_t cap) {
  if (!strcmp(target, "all")) {
    struct buffer buffer;
    buffer_init(&buffer, out, cap);
    buffer_printf(&buffer, "{\"leases\":[");
    bool first = true;
    for (unsigned i = 0; i < 4; i++) {
      char id[16], entry[1024];
      snprintf(id, sizeof(id), "ssh-lease%u", i);
      if (lease_read(id, entry, sizeof(entry)) < 0)
        return -1;
      struct json json;
      bool enabled;
      if (json_parse(&json, entry, strlen(entry)) ||
          settings_boolean(&json, 0, "enabled", &enabled))
        return -1;
      if (!enabled)
        continue;
      uint64_t expiry = 0;
      (void)json_uint(&json, json_get(&json, 0, "expires_ms"), &expiry);
      uint64_t now = boottime_ms();
      size_t size = strlen(entry);
      if (!size || entry[size - 1] != '}')
        return -1;
      entry[size - 1] = 0;
      buffer_printf(&buffer, "%s%s,\"remaining_ms\":%llu}", first ? "" : ",",
                    entry,
                    (unsigned long long)(expiry > now ? expiry - now : 0));
      first = false;
    }
    buffer_printf(&buffer, "]}");
    return buffer.failed ? -1 : (int)buffer.used;
  }
  if (!lease_target(target))
    return -1;
  char path[256];
  lease_path(path, sizeof(path), target, "lease.json");
  if (settings_read_file(path, out, cap) >= 0)
    return (int)strlen(out);
  int n = snprintf(out, cap, "{\"id\":\"%s\",\"enabled\":false,\"port\":%u}",
                   target, 2230u + (unsigned)(target[9] - '0'));
  return n < 0 || (size_t)n >= cap ? -1 : n;
}
static uint32_t wire_u32(const unsigned char *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | p[3];
}
static bool ssh_field(const unsigned char **p,size_t *n,const unsigned char **v,size_t *len) {
  if(*n<4)return false;
  *len=wire_u32(*p);
  if(*len>*n-4)return false;
  *v=*p+4; *p+=4+*len; *n-=4+*len;
  return true;
}
static bool valid_blob(const char *type,const unsigned char *p,size_t n) {
  const unsigned char *v;size_t len;
  if(!ssh_field(&p,&n,&v,&len)||len!=strlen(type)||memcmp(v,type,len))return false;
  bool sk=!strncmp(type,"sk-",3);
  if(!strcmp(type,"ssh-ed25519")||!strcmp(type,"sk-ssh-ed25519@openssh.com")){
    if(!ssh_field(&p,&n,&v,&len)||len!=32)return false;
  } else if(!strcmp(type,"ssh-mldsa44-ed25519")){
    if(!ssh_field(&p,&n,&v,&len)||len!=1344)return false;
  } else {
    const char *curve=NULL;size_t size=0;
    if(!strcmp(type,"ecdsa-sha2-nistp256")||!strcmp(type,"sk-ecdsa-sha2-nistp256@openssh.com")){curve="nistp256";size=65;}
    else if(!strcmp(type,"ecdsa-sha2-nistp384")){curve="nistp384";size=97;}
    else if(!strcmp(type,"ecdsa-sha2-nistp521")){curve="nistp521";size=133;}
    if(!curve||!ssh_field(&p,&n,&v,&len)||len!=8||memcmp(v,curve,len)||
       !ssh_field(&p,&n,&v,&len)||len!=size||v[0]!=4)return false;
  }
  if(sk&&(!ssh_field(&p,&n,&v,&len)||len<4||memcmp(v,"ssh:",4)||memchr(v,0,len)))return false;
  return !n;
}
static int validate_public_key(const char *text, char *canonical, size_t cap,
                               char fingerprint[64]) {
  char type[48],encoded[2049];
  size_t alg=strcspn(text," \t");
  if(!alg||alg>=sizeof(type)||strpbrk(text,"\r\n"))return -1;
  memcpy(type,text,alg);type[alg]=0;
  text+=alg; text+=strspn(text," \t");
  size_t len=strcspn(text," \t");
  if(!len||len%4||len>=sizeof(encoded))return -1;
  memcpy(encoded,text,len);encoded[len]=0;
  unsigned char blob[1536],digest[32],base64[45],roundtrip[2049];
  int n=EVP_DecodeBlock(blob,(const unsigned char*)encoded,(int)len);
  if(n<4)return -1;
  n-=(encoded[len-1]=='=')+(encoded[len-2]=='=');
  if(EVP_EncodeBlock(roundtrip,blob,n)!=(int)len || memcmp(roundtrip,encoded,len)||
     !valid_blob(type,blob,(size_t)n))return -1;
  unsigned size;
  if(!EVP_Digest(blob,n,digest,&size,EVP_sha256(),NULL)||size!=32)return -1;
  EVP_EncodeBlock(base64,digest,32);base64[43]=0;
  snprintf(fingerprint,64,"SHA256:%s",base64);
  int count=snprintf(canonical,cap,"no-agent-forwarding,no-port-forwarding,no-X11-forwarding %s %s\n",type,encoded);
  return count<0||(size_t)count>=cap?-1:count;
}
static int ssh_effective_keys(const char *account, char *out, size_t cap);
static int select_key(const char *supplied, const char *expected,
                      char *canonical, size_t cap) {
  char fingerprint[64];
  if (*supplied) {
    if (validate_public_key(supplied, canonical, cap, fingerprint) < 0)
      return -1;
    return !strcmp(fingerprint, expected) ? 0 : -1;
  }
  char keys[16384];
  if (ssh_effective_keys("admin",keys,sizeof(keys))<0)
    return -1;
  char *save;
  for (char *line = strtok_r(keys, "\n", &save); line;
       line = strtok_r(NULL, "\n", &save)) {
    const char *restricted="no-agent-forwarding,no-port-forwarding,no-X11-forwarding ";
    if (!strncmp(line,restricted,strlen(restricted)))line+=strlen(restricted);
    if (validate_public_key(line, canonical, cap, fingerprint) >= 0 &&
        !strcmp(fingerprint, expected))
      return 0;
  }
  return -1;
}
static int lease_prepare(const struct json *json, int params,
                         const char *target, const char *transaction) {
  if (!lease_target(target) || lease_directory(target))
    return -1;
  char action[16] = "create", candidate[1024], key[3072], metadata_path[256],
       key_path[256];
  if (json_get(json, params, "action") >= 0 &&
      settings_string(json, params, "action", action, sizeof(action), true) < 0)
    return -1;
  lease_path(metadata_path, sizeof(metadata_path), target, "lease.json");
  lease_path(key_path, sizeof(key_path), target, "keys/authorized_keys");
  if (!strcmp(action, "revoke")) {
    const char *const fields[] = {"action"};
    if (json_keys(json, params, fields, 1))
      return -1;
    snprintf(candidate, sizeof(candidate),
             "{\"id\":\"%s\",\"enabled\":false,\"port\":%u}", target,
             2230u + (unsigned)(target[9] - '0'));
    key[0] = 0;
  } else if (!strcmp(action, "create")) {
    const char *fields[] = {"leaseDuration", "keyFingerprint", "leaseUser",
                            NULL, NULL};
    size_t field_count = 3;
    if (json_get(json, params, "action") >= 0)
      fields[field_count++] = "action";
    if (json_get(json, params, "publicKey") >= 0)
      fields[field_count++] = "publicKey";
    unsigned minutes;
    char fingerprint[64], public_key[3072], user[16];
    if (json_keys(json, params, fields, field_count) ||
        settings_integer(json, params, "leaseDuration", 5, 60, &minutes) ||
        (minutes != 5 && minutes != 15 && minutes != 30 && minutes != 60) ||
        settings_string(json, params, "keyFingerprint", fingerprint,
                        sizeof(fingerprint), true) < 0 ||
        settings_string(json, params, "publicKey", public_key,
                        sizeof(public_key), false) < 0 ||
        settings_string(json, params, "leaseUser", user, sizeof(user), true) <
            0 ||
        strcmp(user, "admin") ||
        select_key(public_key, fingerprint, key, sizeof(key)))
      return -1;
    struct buffer buffer;
    buffer_init(&buffer, candidate, sizeof(candidate));
    buffer_printf(&buffer,
                  "{\"id\":\"%s\",\"enabled\":true,\"user\":\"admin\",\"port\":"
                  "%u,\"fingerprint\":",
                  target, 2230u + (unsigned)(target[9] - '0'));
    buffer_string(&buffer, fingerprint);
    char algo[48];
    if(sscanf(key,"%*s %47s",algo)!=1)return -1;
    buffer_printf(&buffer,",\"algorithm\":");
    buffer_string(&buffer,algo);
    buffer_printf(
        &buffer, ",\"expires_ms\":%llu,\"until\":%llu}",
        (unsigned long long)(boottime_ms() + minutes * 60000u),
        (unsigned long long)((uint64_t)time(NULL) * 1000 + minutes * 60000u));
    if (buffer.failed)
      return -1;
  } else
    return -1;
  return settings_snapshot_file(transaction, "lease-old", metadata_path) ||
         settings_snapshot_file(transaction, "lease-old-key", key_path) ||
         settings_put(transaction, "lease-new", candidate, strlen(candidate),
                      0600) ||
         settings_put(transaction, "lease-new-key", key, strlen(key), 0600);
}
static int stop_lease(const char *target) {
  char service[128], cgroup[128], full[768];
  snprintf(service, sizeof(service), "/run/service/%s", target);
  const char *const down[] = {"/bin/s6-svc", "-d", service, NULL};
  if (run(down))
    return -1;
  if (mgmt_test)
    return 0;
  snprintf(cgroup, sizeof(cgroup), "/sys/fs/cgroup/management-%s/cgroup.kill",
           target);
  path_name(full, sizeof(full), cgroup);
  int fd = open(full, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return errno == ENOENT ? 0 : -1;
  int result = full_write(fd, "1\n", 2);
  close_fd(&fd);
  return result;
}
static int address_prefix(const unsigned char *mask, size_t length) {
  unsigned prefix = 0;
  bool ended = false;
  for (size_t byte = 0; byte < length; byte++) {
    for (unsigned bit = 0; bit < 8; bit++) {
      bool set = (mask[byte] & (128u >> bit)) != 0;
      if (ended && set)
        return -1;
      if (set)
        prefix++;
      else
        ended = true;
    }
  }
  return (int)prefix;
}
int administration_firewall(void) {
  if (mgmt_test)
    return 0;
  struct ifaddrs *interfaces;
  if (getifaddrs(&interfaces))
    return -1;
  char rules4[8192], rules6[8192], output[512];
  struct buffer v4, v6;
  buffer_init(&v4, rules4, sizeof(rules4));
  buffer_init(&v6, rules6, sizeof(rules6));
  buffer_printf(&v4, "*filter\n:UI_SSH_IN - [0:0]\n:PHOEBUS_SSH4 - [0:0]\n-F "
                     "UI_SSH_IN\n-F PHOEBUS_SSH4\n");
  buffer_printf(&v6, "*filter\n:PHOEBUS_SSH6 - [0:0]\n-F PHOEBUS_SSH6\n");
  unsigned ipv4_count = 0;
  for (struct ifaddrs *entry = interfaces; entry; entry = entry->ifa_next) {
    if (!entry->ifa_addr || !entry->ifa_netmask ||
        strcmp(entry->ifa_name, "br0") || !(entry->ifa_flags & IFF_UP))
      continue;
    int family = entry->ifa_addr->sa_family;
    const void *address, *mask;
    size_t size;
    if (family == AF_INET) {
      address = &((const struct sockaddr_in *)entry->ifa_addr)->sin_addr;
      mask = &((const struct sockaddr_in *)entry->ifa_netmask)->sin_addr;
      size = 4;
    } else if (family == AF_INET6) {
      address = &((const struct sockaddr_in6 *)entry->ifa_addr)->sin6_addr;
      mask = &((const struct sockaddr_in6 *)entry->ifa_netmask)->sin6_addr;
      size = 16;
    } else
      continue;
    int prefix = address_prefix(mask, size);
    char text[INET6_ADDRSTRLEN];
    if (prefix < 0 || !inet_ntop(family, address, text, sizeof(text))) {
      freeifaddrs(interfaces);
      return -1;
    }
    if (family == AF_INET) {
      ipv4_count++;
      buffer_printf(&v4,
                    "-A UI_SSH_IN -i br0 -s %s/%d -p tcp --dport 2230:2233 -j "
                    "ACCEPT\n-A PHOEBUS_SSH4 -i br0 -s %s/%d -j ACCEPT\n",
                    text, prefix, text, prefix);
    } else {
      buffer_printf(&v6, "-A PHOEBUS_SSH6 -i br0 -s %s/%d -j ACCEPT\n", text,
                    prefix);
    }
  }
  freeifaddrs(interfaces);
  buffer_printf(&v4, "-A UI_SSH_IN -p tcp --dport 2230:2233 -j DROP\n-A "
                     "PHOEBUS_SSH4 -j DROP\nCOMMIT\n");
  buffer_printf(&v6, "-A PHOEBUS_SSH6 -j DROP\nCOMMIT\n");
  if (!ipv4_count || v4.failed || v6.failed)
    return -1;
  /* Refresh the established development-SSH chains, preserving their INPUT
   * hooks. The normal SSH service can subsequently refresh the same chains. */
  const char *const restore4[] = {"/sbin/iptables-restore", "-w", "2", "-n",
                                  NULL};
  const char *const restore6[] = {"/sbin/ip6tables-restore", "-w", "2", "-n",
                                  NULL};
  if (platform_run(restore4, rules4, v4.used, output, sizeof(output), 2500) <
          0 ||
      platform_run(restore6, rules6, v6.used, output, sizeof(output), 2500) < 0)
    return -1;
  const char *const check[] = {"/sbin/iptables", "-w", "2",         "-C",
                               "INPUT",          "-j", "UI_SSH_IN", NULL};
  const char *const insert[] = {
      "/sbin/iptables", "-w", "2", "-I", "INPUT", "1", "-j", "UI_SSH_IN", NULL};
  return run(check) && run(insert) ? -1 : 0;
}

static int lease_apply(const char *target, const char *transaction,
                       bool rollback) {
  if (!lease_target(target) || lease_directory(target) || stop_lease(target))
    return -1;
  char metadata_path[256], key_path[256], config[1024];
  lease_path(metadata_path, sizeof(metadata_path), target, "lease.json");
  lease_path(key_path, sizeof(key_path), target, "keys/authorized_keys");
  if (rollback) {
    if (settings_restore_file(transaction, "lease-old", metadata_path) ||
        settings_restore_file(transaction, "lease-old-key", key_path))
      return -1;
  } else if (settings_install(transaction, "lease-new", metadata_path, 0600) ||
             settings_install(transaction, "lease-new-key", key_path, 0644))
    return -1;
  if (lease_read(target, config, sizeof(config)) < 0)
    return -1;
  struct json json;
  bool enabled;
  if (json_parse(&json, config, strlen(config)) ||
      settings_boolean(&json, 0, "enabled", &enabled))
    return -1;
  if (!enabled)
    return 0;
  uint64_t expiry;
  if (json_uint(&json, json_get(&json, 0, "expires_ms"), &expiry) ||
      expiry <= boottime_ms())
    return 0;
  char expiry_path[256], expiry_value[32];
  lease_path(expiry_path, sizeof(expiry_path), target, "expires");
  int n = snprintf(expiry_value, sizeof(expiry_value), "%llu\n",
                   (unsigned long long)(expiry / 1000));
  if (platform_write(expiry_path, expiry_value, (size_t)n, 0600) ||
      administration_firewall())
    return -1;
  char service[128];
  snprintf(service, sizeof(service), "/run/service/%s", target);
  const char *const up[] = {"/bin/s6-svc", "-u", service, NULL};
  return run(up);
}
uint64_t administration_tick(void) {
  static uint64_t next;
  uint64_t now = boottime_ms();
  if (now < next)
    return next;
  next = now + 1000;
  for (unsigned slot = 0; slot < 4; slot++) {
    char id[16], config[1024];
    snprintf(id, sizeof(id), "ssh-lease%u", slot);
    struct json json;
    bool enabled;
    uint64_t expiry;
    if (lease_read(id, config, sizeof(config)) < 0 ||
        json_parse(&json, config, strlen(config)) ||
        settings_boolean(&json, 0, "enabled", &enabled) || !enabled ||
        json_uint(&json, json_get(&json, 0, "expires_ms"), &expiry) ||
        now < expiry)
      continue;
    if (stop_lease(id))
      continue;
    char path[256], full[768];
    lease_path(path, sizeof(path), id, "lease.json");
    path_name(full, sizeof(full), path);
    (void)unlink(full);
    lease_path(path, sizeof(path), id, "keys/authorized_keys");
    path_name(full, sizeof(full), path);
    (void)unlink(full);
  }
  return next;
}
static int terminal_read(const char *target, char *out, size_t cap) {
  if (strcmp(target, "router"))
    return -1;
  return read_or(ADMIN_DIRECTORY "/terminal.json", "{\"enabled\":false}", out,
                 cap);
}
static int terminal_prepare(const struct json *json, int params,
                            const char *target, const char *transaction) {
  const char *const fields[] = {"enabled"};
  char previous[64], candidate[64];
  bool enabled;
  if (strcmp(target, "router") || directory() ||
      json_keys(json, params, fields, 1) ||
      settings_boolean(json, params, "enabled", &enabled) ||
      terminal_read(target, previous, sizeof(previous)) < 0 ||
      settings_copy_json(json, params, candidate, sizeof(candidate)) < 0)
    return -1;
  return settings_put(transaction, "terminal-new", candidate, strlen(candidate),
                      0600) ||
         settings_put(transaction, "terminal-old", previous, strlen(previous),
                      0600);
}
static int terminal_apply(const char *target, const char *transaction,
                          bool rollback) {
  if (strcmp(target, "router"))
    return -1;
  return settings_install(transaction,
                          rollback ? "terminal-old" : "terminal-new",
                          ADMIN_DIRECTORY "/terminal.json", 0600);
}
/* All cursors are offsets into fixed tmpfs segments. An inode change means
 * rotation, so a reader must restart instead of splicing two generations. */
static int journal_page(bool events, const char *cursor, char *out, size_t cap) {
  const char *const system_files[] = {"/run/router-boot", "/run/router-log.1",
                                      "/run/router-log"};
  const char *const event_files[] = {"/run/router-events.1", "/run/router-events"};
  unsigned index = 0, offset = 0;
  unsigned long long inode = 0;
  char extra;
  if (strcmp(cursor, "start") &&
      (strspn(cursor, "0123456789.") != strlen(cursor) ||
       sscanf(cursor, "%u.%llu.%u%c", &index, &inode, &offset, &extra) != 3))
    return -1;
  unsigned last = events ? 1 : 2;
  if (index > last || offset > 270000) return -1;
  char text[3585] = "", next[64] = "";
  bool reset = false, more = false, available = false;
  for (; index <= last; index++) {
    int fd = fixed_open(events ? event_files[index] : system_files[index],
                        O_RDONLY | O_NONBLOCK, 0);
    if (fd < 0) {
      if (errno != ENOENT) return -1;
      if (inode) { reset = true; break; }
      continue;
    }
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || (st.st_mode & 077) ||
        st.st_uid != (mgmt_test ? geteuid() : 0) || st.st_size > 270000) {
      close_fd(&fd);
      return -1;
    }
    available = true;
    if ((inode && inode != st.st_ino) || offset > st.st_size) {
      close_fd(&fd);
      reset = true;
      break;
    }
    ssize_t length = pread(fd, text, sizeof(text)-1, offset);
    close_fd(&fd);
    if (length < 0) return -1;
    text[length] = 0;
    offset += length;
    snprintf(next,sizeof(next),"%u.%llu.%u",index,(unsigned long long)st.st_ino,offset);
    if (offset < st.st_size) { more = true; break; }
    if (index == last || (!events && !index && st.st_size < 256*1024)) break;
    if (length) {
      snprintf(next,sizeof(next),"%u.0.0",index+1);
      more = true;
      break;
    }
    offset = 0;
    inode = 0;
  }
  struct buffer b;
  buffer_init(&b,out,cap);
  buffer_printf(&b,"{\"output\":");
  buffer_string(&b,text);
  buffer_printf(&b,",\"cursor\":\"%s\",\"more\":%s,\"reset\":%s,\"available\":%s}",
                next,more?"true":"false",reset?"true":"false",available?"true":"false");
  return b.failed ? -1 : (int)b.used;
}

/* s6_svstatus_unpack: 24 timestamp bytes, big-endian 64-bit PID,
 * wait status and flags. Only inspect live scandir entries, never argv. */
static int supervised_services(char *out, size_t cap) {
  char path[768];
  path_name(path,sizeof(path),"/run/service");
  DIR *dir = opendir(path);
  if (!dir) return -1;
  struct buffer b;
  buffer_init(&b,out,cap);
  buffer_printf(&b,"{\"services\":[");
  unsigned count = 0;
  struct dirent *entry;
  while ((entry = readdir(dir))) {
    const char *name = entry->d_name;
    if (*name == '.' || strlen(name)>63 ||
        name[strspn(name,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._@-")]) continue;
    char status[96];
    snprintf(status,sizeof(status),"%.63s/supervise/status",name);
    int fd=openat(dirfd(dir),status,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) continue;
    unsigned char bytes[35];
    struct stat st;
    bool valid = !fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_size==35 &&
                 read(fd,bytes,sizeof(bytes))==35;
    close_fd(&fd);
    if (!valid) continue;
    uint64_t pid=0;
    for (int i=24;i<32;i++) pid=(pid<<8)|bytes[i];
    if (pid>INT32_MAX) continue;
    if (b.capacity-b.used<160) break;
    buffer_printf(&b,"%s{\"name\":\"%s\",\"pid\":%u,\"status\":\"%s\"}",
                  count++?",":"",name,(unsigned)pid,
                  bytes[34]&2?"finishing":!pid?"stopped":bytes[34]&1?"paused":"running");
  }
  closedir(dir);
  buffer_printf(&b,"],\"truncated\":%s}",entry?"true":"false");
  return b.failed?-1:(int)b.used;
}

#include "maintenance.h"
#include "performance.h"
#include "access-policy.h"
#include "ssh-policy.h"
#include "adguard.h"
#include "ipsec.h"
int administration_operation(const char *operation, const struct json *json,
                             int params, char *out, size_t cap) {
  const char *const fields[] = {"tool", "target"};
  char tool[16], target[254], result[4096];
  if (strcmp(operation, "diagnostic.run") ||
      json_keys(json, params, fields, 2) ||
      settings_string(json, params, "tool", tool, sizeof(tool), true) < 0 ||
      settings_string(json, params, "target", target, sizeof(target), false) <
          0)
    return -1;
  if (!strcmp(tool,"storage") && !*target)return storage_report(out,cap);
  if (!strcmp(tool,"catalog"))return catalog_report(target,out,cap);
  if (!strcmp(tool,"reboot") && !strcmp(target,"confirm")) {
    if (mgmt_test || settings_busy() || wifi_busy() || settings_recovery_required() ||
        access("/data/config/pending",F_OK)==0 || !access("/run/power/active",F_OK))return -1;
    const char *const argv[]={"/sbin/reboot",NULL};
    if (run(argv))return -1;
    return snprintf(out,cap,"{\"rebooting\":true}");
  }
  if (!strcmp(tool,"sqm")&&!*target)return network_sqm_status(out,cap);
  if (!strncmp(tool,"ssh",3))return ssh_diagnostic(tool,target,out,cap);
  if (!strncmp(tool,"adguard-",8))return adguard_diagnostic(tool,target,out,cap);
  if (!strcmp(tool,"guard-list")&&strlen(target)<=3&&strspn(target,"0123456789")==strlen(target))
    return guard_call("list",target,out,cap);
  if ((!strcmp(tool,"quarantine")||!strcmp(tool,"unblock")||!strcmp(tool,"release"))&&
      (settings_ipv4(target)||settings_ipv6(target))&&strcmp(access_source(),target))
  {
    int n=guard_call(tool,target,out,cap);
    if(n>0&&!strcmp(tool,"quarantine")){
      /* Releasing quarantine must never resurrect an idle session token. */
      char payload[96],reply[512];
      snprintf(payload,sizeof(payload),"{\"source\":\"%.45s\"}",target);
      int count=ipc_rpc(AUTH,"session.quarantine",payload,reply,sizeof(reply),400);
      struct json parsed;uint64_t code=0;
      if(count<=0||json_parse(&parsed,reply,(size_t)count)||
         json_uint(&parsed,json_get(&parsed,0,"status"),&code)||code!=200)return -1;
    }
    return n;
  }
  if (!strcmp(tool, "journal") || !strcmp(tool, "events"))
    return journal_page(!strcmp(tool, "events"), target, out, cap);
  if (!strcmp(tool, "services") && !*target)
    return supervised_services(out, cap);
  const char *const choices[] = {"ping", "traceroute", "dns", "route", "route6"};
  if (!settings_enum(tool, choices, 5) ||
      (strcmp(tool, "route") && strcmp(tool,"route6") &&
       (!*target || (!settings_hostname(target) && !settings_ipv4(target) &&
                     !settings_ipv6(target)))))
    return -1;
  const char *const ping[] = {"/bin/ping", "-c", "2", "-W", "1", target, NULL};
  const char *const traceroute[] = {
      "/usr/bin/traceroute", "-m", "5", "-q", "1", "-w", "1", target, NULL};
  const char *const dns[] = {"/usr/bin/nslookup", target, NULL};
  const char *const route[] = {"/usr/sbin/ip-full", "route", "show", NULL};
  const char *const route6[] = {"/usr/sbin/ip-full", "-6", "route", "show", NULL};
  const char *const *argv = !strcmp(tool,"route6") ? route6 : !strcmp(tool, "ping")         ? ping
                            : !strcmp(tool, "traceroute") ? traceroute
                            : !strcmp(tool, "dns")        ? dns
                                                          : route;
  result[0] = 0;
  int status = platform_run(argv, NULL, 0, result, sizeof(result), 1800);
  struct buffer buffer;
  buffer_init(&buffer, out, cap);
  buffer_printf(&buffer, "{\"output\":");
  buffer_string(&buffer, result);
  buffer_printf(&buffer, ",\"completed\":%s}", status >= 0 ? "true" : "false");
  return buffer.failed ? -1 : (int)buffer.used;
}
const struct settings_adapter administration_adapters[] = {
    {"webaccess", true, webaccess_read, webaccess_prepare, webaccess_apply, NULL},
    {"guard", false, guard_read, guard_prepare, guard_apply, NULL},
    {"sshpolicy", false, sshpolicy_read, sshpolicy_prepare, sshpolicy_apply, NULL},
    {"sshkey", false, sshkey_read, sshkey_prepare, sshkey_apply, NULL},
    {"adguard", true, adguard_read, adguard_prepare, adguard_apply, NULL},
    {"ipsec", true, ike_read, ike_prepare, ike_apply, NULL},
    {"performance", false, performance_read, performance_prepare, performance_apply, NULL},
    {"recovery", false, recovery_read, recovery_prepare, recovery_apply, NULL},
    {"system", false, system_read, system_prepare, system_apply, NULL},
    {"terminal", false, terminal_read, terminal_prepare, terminal_apply, NULL},
    {"leds", false, leds_read, leds_prepare, leds_apply, NULL},
    {"services", false, service_read, service_prepare, service_apply, NULL},
    {"sshlease", true, lease_read, lease_prepare, lease_apply, NULL},
};
const size_t administration_adapters_count =
    sizeof(administration_adapters) / sizeof(administration_adapters[0]);
