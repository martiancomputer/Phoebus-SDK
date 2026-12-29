/* SPDX-License-Identifier: GPL-2.0-or-later */
/* RAM-only SSID transactions. No radio/security/policy or flash mutations. */
#include "common.h"
#include "settings.h"
#include "config-store.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define WDIR RUNTIME "/mgmtd/wifi"
#define FILE_MAX 16384
enum phase { IDLE, APPLYING, PENDING, COMMITTED, REVERTING, REVERTED, FAILED, CONFIRMING };
static const char *const phases[] = {
    "idle",         "applying", "pending_confirmation", "committed",
    "rolling_back", "reverted", "recovery_failed", "pending_confirmation"};
static const char *const conf[] = {"/etc/hostapd-2g.conf", "/etc/hostapd.conf"};
static const char *const meta[] = {"/etc/router-mgmt/radio2.conf",
                                   "/etc/router-mgmt/radio5.conf"};
static const char *const iface[] = {"wlan1", "wlan0"};
static struct journal {
  uint32_t magic, version, phase, mask;
  uint64_t deadline;
  char id[36], key[65], ssid[2][33];
  unsigned char owner[32];
} tx;
static pid_t child;
static bool usable, terminating;
static unsigned char nonce[32];

static int read_file(const char *path, char *out, size_t cap) {
  int fd = fixed_open(path, O_RDONLY | O_NONBLOCK, 0);
  struct stat st;
  if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 ||
      st.st_uid != (mgmt_test ? geteuid() : 0) || (st.st_mode & 0022) ||
      st.st_size < 0 || (uint64_t)st.st_size >= cap) {
    close_fd(&fd);
    return -1;
  }
  size_t used = 0;
  ssize_t n;
  while (used < (size_t)st.st_size) {
    n = read(fd, out + used, (size_t)st.st_size - used);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0) {
      close_fd(&fd);
      return -1;
    }
    used += (size_t)n;
  }
  close_fd(&fd);
  out[used] = 0;
  return (int)used;
}
static int replace_file(const char *path, const void *data, size_t n,
                        mode_t mode) {
  bool durable_etc = !strncmp(path,"/etc/",5) && !access("/run/persistent-config-v2",F_OK);
  char dir[128];
  if (strlen(path) >= sizeof(dir))
    return -1;
  strcpy(dir, path);
  char *base = strrchr(dir, '/');
  if (!base)
    return -1;
  *base++ = 0;
  int fd = fixed_open(dir, O_DIRECTORY | O_RDONLY, 0);
  if (fd < 0)
    return -1;
  struct stat st;
  struct statfs fs;
  int result = -1;
  if (!fstat(fd, &st) && st.st_uid == (mgmt_test ? geteuid() : 0) &&
      !(st.st_mode & 0022) && !fstatfs(fd, &fs) &&
      (mgmt_test || (unsigned long)fs.f_type == (unsigned long)TMPFS_MAGIC ||
       (unsigned long)fs.f_type == (unsigned long)RAMFS_MAGIC ||
       (durable_etc && (unsigned long)fs.f_type == 0x24051905UL)))
    result = atomic_write(fd, base, data, n, mode);
  close_fd(&fd);
  return result;
}
static int snapshot(const char *name, const char *data, size_t n) {
  char path[128];
  snprintf(path, sizeof(path), WDIR "/%s", name);
  return replace_file(path, data, n, 0600);
}
static int stored(const char *name, char *data, size_t cap) {
  char path[128];
  snprintf(path, sizeof(path), WDIR "/%s", name);
  return read_file(path, data, cap);
}
static int save(void) { return snapshot("journal", (char *)&tx, sizeof(tx)); }
static bool ssid_valid(const char *s, size_t n) {
  if (!n || n > 32 || strlen(s) != n)
    return false;
  for (size_t i = 0; i < n; ++i)
    if ((unsigned char)s[i] < 32 || (unsigned char)s[i] == 127)
      return false;
  return true;
}
static int ssid_get(const char *text, char *ssid) {
  bool found = false;
  while (*text) {
    const char *end = strchr(text, '\n');
    size_t n = end ? (size_t)(end - text) : strlen(text);
    if (n >= 5 && !memcmp(text, "ssid=", 5)) {
      if (found || n - 5 > 32)
        return -1;
      memcpy(ssid, text + 5, n - 5);
      ssid[n - 5] = 0;
      found = true;
    } else if (n >= 6 && !memcmp(text, "ssid2=", 6)) {
      if (found || !n || n - 6 > 64 || (n - 6) % 2)
        return -1;
      char hex[65];
      memcpy(hex, text + 6, n - 6);
      hex[n - 6] = 0;
      if (hex_decode(hex, (n - 6) / 2, (unsigned char *)ssid))
        return -1;
      ssid[(n - 6) / 2] = 0;
      found = true;
    }
    if (!end)
      break;
    text = end + 1;
  }
  return found && ssid_valid(ssid, strlen(ssid)) ? 0 : -1;
}
static int rewrite(const char *input, const char *ssid, char *out, size_t cap,
                   bool public) {
  struct buffer b;
  buffer_init(&b, out, cap);
  bool done = false;
  while (*input) {
    const char *end = strchr(input, '\n');
    size_t n = end ? (size_t)(end - input) : strlen(input);
    if ((n >= 5 && !memcmp(input, "ssid=", 5)) ||
        (n >= 6 && !memcmp(input, "ssid2=", 6))) {
      if (done)
        return -1;
      done = true;
      if (public)
        buffer_printf(&b, "ssid=%s\n", ssid);
      else {
        char hex[65];
        hex_encode((const unsigned char *)ssid, strlen(ssid), hex);
        buffer_printf(&b, "ssid2=%s\n", hex);
      }
    } else
      buffer_printf(&b, "%.*s\n", (int)n, input);
    if (!end)
      break;
    input = end + 1;
  }
  if (!done)
    return -1;
  return b.failed ? -1 : (int)b.used;
}
static int revision(char *out, char ssid[2][33]) {
  char text[2][FILE_MAX];
  int n[2];
  for (unsigned i = 0; i < 2; ++i) {
    n[i] = read_file(conf[i], text[i], sizeof(text[i]));
    if (n[i] <= 0 || ssid_get(text[i], ssid[i])) {
      explicit_bzero(text, sizeof(text));
      return -1;
    }
  }
  /* A private per-boot nonce keeps this public CAS revision from becoming a
   * reusable verifier for PSKs appearing in otherwise predictable config. */
  unsigned char digest[32];
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  unsigned len = 0;
  bool ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) &&
            EVP_DigestUpdate(ctx, nonce, sizeof(nonce));
  for (unsigned i = 0; i < 2 && ok; ++i)
    ok = EVP_DigestUpdate(ctx, text[i], (size_t)n[i] + 1);
  ok = ok && EVP_DigestFinal_ex(ctx, digest, &len) && len == 32;
  EVP_MD_CTX_free(ctx);
  explicit_bzero(text, sizeof(text));
  if (!ok)
    return -1;
  strcpy(out, "w-");
  hex_encode(digest, 32, out + 2);
  return 0;
}
static int status_json(char *out, size_t cap) {
  char rev[67], names[2][33];
  bool valid = usable && !revision(rev, names);
  struct buffer b;
  buffer_init(&b, out, cap);
  buffer_printf(
      &b,
      "{\"available\":%s,\"persistent\":%s,\"ssid_only\":true,\"revision\":",
      valid ? "true" : "false", persistent_configuration() ? "true" : "false");
  if (valid)
    buffer_string(&b, rev);
  else
    buffer_printf(&b, "null");
  buffer_printf(&b, ",\"ssid2\":");
  if (valid)
    buffer_string(&b, names[0]);
  else
    buffer_printf(&b, "null");
  buffer_printf(&b, ",\"ssid5\":");
  if (valid)
    buffer_string(&b, names[1]);
  else
    buffer_printf(&b, "null");
  buffer_printf(&b, ",\"transaction_id\":");
  buffer_string(&b, tx.id);
  buffer_printf(
      &b, ",\"state\":\"%s\",\"remaining_ms\":%llu,\"confirm_seconds\":%u}",
      phases[tx.phase <= CONFIRMING ? tx.phase : FAILED],
      (unsigned long long)(tx.deadline > boottime_ms()
                               ? tx.deadline - boottime_ms()
                               : 0),
      confirmation_seconds());
  return b.failed ? -1 : (int)b.used;
}
void wifi_publish_status(void) {
  char output[1024];
  int n = status_json(output, sizeof(output));
  if (n > 0)
    (void)replace_file(RUNTIME "/wifi-status.json", output, (size_t)n, 0644);
}
static int command(unsigned band, const char *command, char *out, size_t cap) {
  struct sockaddr_un local = {.sun_family = AF_UNIX},
                     peer = {.sun_family = AF_UNIX};
  char fixed[128], path[768];
  snprintf(fixed, sizeof(fixed), WDIR "/ctl-%ld-%u", (long)getpid(), band);
  path_name(path, sizeof(path), fixed);
  if (strlen(path) >= sizeof(local.sun_path))
    return -1;
  strcpy(local.sun_path, path);
  snprintf(fixed, sizeof(fixed), "/var/run/hostapd/%s", iface[band]);
  path_name(path, sizeof(path), fixed);
  if (strlen(path) >= sizeof(peer.sun_path))
    return -1;
  strcpy(peer.sun_path, path);
  struct stat st;
  if (lstat(path, &st) || !S_ISSOCK(st.st_mode) ||
      st.st_uid != (mgmt_test ? geteuid() : 0))
    return -1;
  int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0),
      result = -1;
  if (fd < 0)
    return -1;
  if (!bind(fd, (void *)&local, sizeof(local)) &&
      !connect(fd, (void *)&peer, sizeof(peer)) &&
      send(fd, command, strlen(command), MSG_NOSIGNAL) ==
          (ssize_t)strlen(command)) {
    struct pollfd p = {.fd = fd, .events = POLLIN};
    if (poll(&p, 1, 800) > 0) {
      ssize_t n = recv(fd, out, cap - 1, MSG_DONTWAIT);
      if (n > 0) {
        out[n] = 0;
        result = (int)n;
      }
    }
  }
  close_fd(&fd);
  unlink(local.sun_path);
  return result;
}
static int ap_check(unsigned band, const char *ssid, bool reload) {
#ifdef MGMT_TEST
  if (mgmt_test) {
    char mode[40];
    if (read_small(RUNTIME "/wifi-fault", mode, sizeof(mode)) > 0) {
      if (reload &&
          (!strncmp(mode, "fail-once", 9) || !strncmp(mode, "hang-once", 9))) {
        char path[768];
        path_name(path, sizeof(path), RUNTIME "/wifi-fault");
        unlink(path);
        if (mode[0] == 'h')
          for (;;)
            pause();
        return -1;
      }
      if (!strncmp(mode, reload ? "fail" : "health", reload ? 4 : 6))
        return -1;
      if (!strncmp(mode, "hang", 4) && reload)
        for (;;)
          pause();
    }
    char real[8];
    if (read_small(RUNTIME "/wifi-real-control", real, sizeof(real)) <= 0)
      return 0;
  }
#endif
  char output[8192];
  if (reload && (command(band, "RELOAD", output, sizeof(output)) < 0 ||
                 strncmp(output, "OK", 2)))
    return -1;
  if (command(band, "STATUS", output, sizeof(output)) < 0 ||
      strncmp(output, "state=ENABLED\n", 14))
    return -1;
  if (!ssid)
    return 0;
  /* hostapd STATUS uses printf_encode(), including quotes/backslashes. */
  char escaped[129], *p = escaped;
  const unsigned char *s = (const unsigned char *)ssid;
  for (; *s; ++s) {
    if (*s == '"' || *s == '\\') {
      *p++ = '\\';
      *p++ = (char)*s;
    } else if (*s >= 32 && *s <= 126)
      *p++ = (char)*s;
    else {
      snprintf(p, 5, "\\x%02x", *s);
      p += 4;
    }
  }
  *p = 0;
  char expected[160];
  snprintf(expected, sizeof(expected), "\nssid[0]=%s\n", escaped);
  return strstr(output, expected) ? 0 : -1;
}
static int work(bool revert) {
  char buffer[FILE_MAX], ssid[33];
  int result = 0;
  if (!revert)
    for (unsigned i = 0; i < 2; ++i)
      if (tx.mask & (1u << i)) {
        char name[24];
        snprintf(name, sizeof(name), "old%u", i);
        if (stored(name, buffer, sizeof(buffer)) <= 0 ||
            ssid_get(buffer, ssid) || ap_check(i, ssid, false)) {
          explicit_bzero(buffer, sizeof(buffer));
          return -1;
        }
      }
  for (unsigned i = 0; i < 2; ++i)
    if (tx.mask & (1u << i)) {
      char name[24];
      snprintf(name, sizeof(name), "%s%u", revert ? "old" : "new", i);
      int n = stored(name, buffer, sizeof(buffer));
      if (n <= 0 || ssid_get(buffer, ssid) ||
          replace_file(conf[i], buffer, (size_t)n, 0600)) {
        result = -1;
        if (revert)
          continue;
        goto failed;
      }
      snprintf(name, sizeof(name), "%smeta%u", revert ? "old" : "new", i);
      n = stored(name, buffer, sizeof(buffer));
      if (n <= 0 || replace_file(meta[i], buffer, (size_t)n, 0644)) {
        result = -1;
        if (revert)
          continue;
        goto failed;
      }
    }
  for (unsigned i = 0; i < 2; ++i)
    if (tx.mask & (1u << i)) {
      char name[24];
      snprintf(name, sizeof(name), "%s%u", revert ? "old" : "new", i);
      int n = stored(name, buffer, sizeof(buffer));
      if (n <= 0 || ssid_get(buffer, ssid) || ap_check(i, ssid, true))
        result = -1;
    }
  explicit_bzero(buffer, sizeof(buffer));
  return result;
failed:
  explicit_bzero(buffer, sizeof(buffer));
  return -1;
}
static int launch(bool revert) {
  pid_t parent = getpid(), pid = fork();
  if (pid < 0)
    return -1;
  if (!pid) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
      _exit(1);
    prctl(PR_SET_NAME, "wifi-apply");
    for (int fd = 3; fd < 128; ++fd)
      close(fd);
    if (!mgmt_test) {
      struct __user_cap_header_struct h = {.version =
                                               _LINUX_CAPABILITY_VERSION_3};
      struct __user_cap_data_struct c[2] = {{0}, {0}};
      if (syscall(SYS_capset, &h, c))
        _exit(1);
    }
    struct rlimit cpu = {5, 5};
    if (setrlimit(RLIMIT_CPU, &cpu))
      _exit(1);
    _exit(work(revert) ? 1 : 0);
  }
  child = pid;
  terminating = false;
  tx.phase = revert ? REVERTING : APPLYING;
  tx.deadline = boottime_ms() + MGMT_APPLY_SECONDS * 1000u;
  wifi_publish_status();
  return 0;
}
static void rollback(void) {
  tx.phase = REVERTING;
  tx.deadline = boottime_ms() + MGMT_APPLY_SECONDS * 1000u;
  if (save() || launch(true)) {
    tx.phase = FAILED;
    usable = false;
    tx.deadline = 0;
    (void)save();
    wifi_publish_status();
  }
}
static int wifi_setup(void) {
  usable = false;
  char path[768];
  path_name(path, sizeof(path), WDIR);
  if (mkdir(path, 0700) && errno != EEXIST)
    return -1;
  int dir = fixed_open(WDIR, O_RDONLY | O_DIRECTORY, 0);
  struct stat st;
  struct statfs fs;
  if (dir < 0 || fstat(dir, &st) || st.st_uid != (mgmt_test ? geteuid() : 0) ||
      (st.st_mode & 0077) || fstatfs(dir, &fs) ||
      (!mgmt_test && (unsigned long)fs.f_type != (unsigned long)TMPFS_MAGIC &&
       (unsigned long)fs.f_type != (unsigned long)RAMFS_MAGIC)) {
    close_fd(&dir);
    return -1;
  }
  close_fd(&dir);
  char raw[sizeof(nonce) + 1];
  int n = stored("nonce", raw, sizeof(raw));
  if (n == (int)sizeof(nonce))
    memcpy(nonce, raw, sizeof(nonce));
  else if (n >= 0 || random_bytes(nonce, sizeof(nonce)) ||
           snapshot("nonce", (char *)nonce, sizeof(nonce)))
    return -1;
  explicit_bzero(raw, sizeof(raw));
  char journal[sizeof(tx) + 1];
  n = stored("journal", journal, sizeof(journal));
  if (n >= 0) {
    if (n != (int)sizeof(tx))
      return -1;
    memcpy(&tx, journal, sizeof(tx));
    explicit_bzero(journal, sizeof(journal));
    if (tx.magic != 0x57494649 || tx.version != 1 || tx.phase > CONFIRMING ||
        tx.mask > 3 || tx.id[sizeof(tx.id) - 1] || tx.key[64] ||
        tx.ssid[0][32] || tx.ssid[1][32])
      return -1;
    usable = true;
    if (tx.phase == CONFIRMING) {
      int matched = confirmed_settings_match("wifi-commit-id", tx.id);
      if (matched < 0) return -1;
      if (matched) { tx.phase = COMMITTED; (void)save(); }
      else rollback();
    } else if (tx.phase == APPLYING || tx.phase == PENDING || tx.phase == REVERTING ||
        tx.phase == FAILED)
      rollback();
  } else if (errno != ENOENT)
    return -1;
  else
    usable = true;
  wifi_publish_status();
  return 0;
}
int wifi_init(void) {
  int result = wifi_setup();
  if (result) {
    usable = false;
    wifi_publish_status();
  }
  return result;
}

static const char *commit_applied_wifi(void) {
  char current[FILE_MAX], candidate[FILE_MAX];
  bool same = true;
  for (unsigned i = 0; i < 2 && same; ++i)
    if (tx.mask & (1u << i)) {
      char name[24];
      snprintf(name, sizeof(name), "new%u", i);
      int a = read_file(conf[i], current, sizeof(current)),
          b = stored(name, candidate, sizeof(candidate));
      if (a < 0 || b != a || memcmp(current, candidate, (size_t)a))
        same = false;
    }
  explicit_bzero(current, sizeof(current));
  explicit_bzero(candidate, sizeof(candidate));
  if (!same) {
    rollback();
    return "candidate_changed_during_confirmation";
  }
  tx.phase = CONFIRMING;
  tx.deadline = 0;
  int commit_result = save() ? -1 : commit_confirmed_settings("wifi-commit-id", tx.id);
  if (commit_result == -2) {
    usable = false;
    return "durability_uncertain";
  } else if (commit_result) {
    rollback();
    return "confirmation_failed";
  } else {
    tx.phase = COMMITTED;
    (void)save();
    wifi_publish_status();
  }
  return NULL;
}
bool wifi_reaped(pid_t pid, int status) {
  if (pid != child || !child)
    return false;
  child = 0;
  bool ok = !terminating && WIFEXITED(status) && WEXITSTATUS(status) == 0;
  terminating = false;
  if (tx.phase == APPLYING) {
    if (ok) {
      tx.phase = PENDING;
      unsigned seconds = confirmation_seconds();
      if (!seconds) {
        (void)commit_applied_wifi();
        return true;
      }
      tx.deadline = boottime_ms() + seconds * 1000u;
      if (save())
        rollback();
      else
        wifi_publish_status();
    } else
      rollback();
  } else {
    if (ok && persistent_configuration() && config_store_end(mgmt_test ? mgmt_prefix : "/")) ok = false;
    tx.phase = ok ? REVERTED : FAILED;
    tx.deadline = 0;
    if (!ok)
      usable = false;
    if (save())
      usable = false;
    wifi_publish_status();
  }
  return true;
}
uint64_t wifi_tick(void) {
  uint64_t now = boottime_ms();
  if (child) {
    if (now >= tx.deadline && !terminating) {
      kill(child, SIGKILL);
      terminating = true;
    }
    return now + 100;
  }
  if (tx.phase == PENDING && now >= tx.deadline)
    rollback();
  return child ? now + 100 : tx.phase == PENDING ? tx.deadline : UINT64_MAX;
}
void wifi_shutdown(void) {
  if (child) {
    kill(child, SIGKILL);
    while (waitpid(child, NULL, 0) < 0 && errno == EINTR)
      ;
    child = 0;
  }
  if (tx.phase == APPLYING || tx.phase == PENDING || tx.phase == REVERTING) {
    tx.phase = REVERTING;
    (void)save();
    bool ok = !work(true);
    if (ok && persistent_configuration() && config_store_end(mgmt_test ? mgmt_prefix : "/")) ok = false;
    tx.phase = ok ? REVERTED : FAILED;
    tx.deadline = 0;
    (void)save();
    wifi_publish_status();
  }
}
static unsigned authorize(const struct request *r, char owner[65],
                          bool mutation, uint64_t *expiry) {
  char token[65], csrf[65], payload[256], reply[1024];
  const char *const keys[] = {"token", "csrf", "data"};
  if (json_keys(&r->json, r->payload, keys, 3) ||
      json_string(&r->json, json_get(&r->json, r->payload, "token"), token,
                  sizeof(token)) != 64 ||
      json_string(&r->json, json_get(&r->json, r->payload, "csrf"), csrf,
                  sizeof(csrf)) < 0)
    return 400;
  unsigned char decoded[32];
  if (hex_decode(token, 32, decoded) ||
      (mutation && hex_decode(csrf, 32, decoded)))
    return 401;
  char *op = mutation ? "session.authorize" : "session.validate";
  snprintf(payload, sizeof(payload),
           mutation ? "{\"token\":\"%s\",\"csrf\":\"%s\"}"
                    : "{\"token\":\"%s\"}",
           token, csrf);
  int n = ipc_rpc(AUTH, op, payload, reply, sizeof(reply), 500);
  explicit_bzero(payload, sizeof(payload));
  explicit_bzero(csrf, sizeof(csrf));
  uint64_t code = 503;
  struct json j;
  if (n > 0 && !json_parse(&j, reply, (size_t)n)) {
    (void)json_uint(&j, json_get(&j, 0, "status"), &code);
    if (code == 200 && expiry) {
      int result = json_get(&j, 0, "result");
      if (json_uint(&j, json_get(&j, result, "expires_boottime_ms"), expiry))
        code = 503;
    }
  }
  if (code == 200)
    strcpy(owner, token);
  explicit_bzero(token, sizeof(token));
  return (unsigned)code;
}
void wifi_request(int fd, enum role role, const struct request *r) {
  char output[1024], owner[65] = "";
  unsigned code = 200;
  const char *error = NULL;
  bool inspect = !strcmp(r->op, "wifi.inspect");
  bool status = !strcmp(r->op, "wifi.status");
  bool apply = !strcmp(r->op, "wifi.apply"),
       confirm = !strcmp(r->op, "wifi.confirm"),
       revert = !strcmp(r->op, "wifi.revert");
  uint64_t expiry = 0;
  if (inspect && role == ADMIN) {
    if (!usable)
      code = 503;
    for (unsigned i = 0; i < 2 && code == 200; ++i)
      if (ap_check(i, NULL, false))
        code = 503;
  } else if (role != CONFIG || (!status && !apply && !confirm && !revert))
    code = 403;
  else
    code = authorize(r, owner, !status, &expiry);
  if (code != 200) {
    reply_send(fd, r->id, code, "wifi_not_authorized_or_unavailable", NULL);
    return;
  }
  if (inspect || status)
    goto done;
  if (!usable && !(confirm && tx.phase == CONFIRMING)) {
    code = 503;
    error = "wifi_recovery_required";
    goto done;
  }
  unsigned char digest[32];
  if (apply &&
      expiry <
          boottime_ms() + (confirmation_seconds() + MGMT_APPLY_SECONDS) * 1000u) {
    code = 409;
    error = "session_near_expiry_login_again";
    goto done;
  }
  SHA256((unsigned char *)owner, strlen(owner), digest);
  int data = json_get(&r->json, r->payload, "data");
  if (apply) {
    const char *const keys[] = {"revision", "idempotency_key", "ssid2",
                                "ssid5"};
    char expected[67], key[65], wanted[2][33], rev[67], names[2][33];
    int n2 =
        json_string(&r->json, json_get(&r->json, data, "ssid2"), wanted[0], 33);
    int n5 =
        json_string(&r->json, json_get(&r->json, data, "ssid5"), wanted[1], 33);
    int kn = json_string(&r->json, json_get(&r->json, data, "idempotency_key"),
                         key, sizeof(key));
    if (json_keys(&r->json, data, keys, 4) ||
        json_string(&r->json, json_get(&r->json, data, "revision"), expected,
                    sizeof(expected)) != 66 ||
        n2 <= 0 || n5 <= 0 || !ssid_valid(wanted[0], (size_t)n2) ||
        !ssid_valid(wanted[1], (size_t)n5) || kn < 8 || kn > 64) {
      code = 422;
      error = "invalid_ssid_change";
      goto done;
    }
    for (int i = 0; i < kn; ++i)
      if (!((key[i] >= 'a' && key[i] <= 'z') ||
            (key[i] >= 'A' && key[i] <= 'Z') ||
            (key[i] >= '0' && key[i] <= '9') || key[i] == '_' ||
            key[i] == '-')) {
        code = 422;
        error = "invalid_idempotency_key";
        goto done;
      }
    if (!strcmp(key, tx.key) && secure_equal(digest, tx.owner, 32)) {
      if (strcmp(wanted[0], tx.ssid[0]) || strcmp(wanted[1], tx.ssid[1])) {
        code = 409;
        error = "idempotency_conflict";
      }
      goto done;
    }
    if (child || tx.phase == PENDING || settings_busy()) {
      code = 409;
      error = "transaction_busy";
      goto done;
    }
    if (revision(rev, names) || strcmp(rev, expected)) {
      code = 409;
      error = "revision_conflict";
      goto done;
    }
    unsigned mask = 0;
    for (unsigned i = 0; i < 2; ++i)
      if (strcmp(names[i], wanted[i]))
        mask |= 1u << i;
    if (!mask)
      goto done;
    char old[FILE_MAX], next[FILE_MAX], name[24];
    bool ok = true;
    for (unsigned i = 0; i < 2 && ok; ++i)
      if (mask & (1u << i)) {
        int n = read_file(conf[i], old, sizeof(old));
        /* A precomputed WPA2 PMK cannot be re-derived for another SSID. */
        if (n <= 0 ||
            (!strstr(old, "\nwpa_passphrase=") && strstr(old, "\nwpa_psk="))) {
          ok = false;
          break;
        }
        snprintf(name, sizeof(name), "old%u", i);
        if (snapshot(name, old, (size_t)n)) {
          ok = false;
          break;
        }
        n = rewrite(old, wanted[i], next, sizeof(next), false);
        snprintf(name, sizeof(name), "new%u", i);
        if (n <= 0 || snapshot(name, next, (size_t)n)) {
          ok = false;
          break;
        }
        n = read_file(meta[i], old, sizeof(old));
        snprintf(name, sizeof(name), "oldmeta%u", i);
        if (n <= 0 || snapshot(name, old, (size_t)n)) {
          ok = false;
          break;
        }
        n = rewrite(old, wanted[i], next, sizeof(next), true);
        snprintf(name, sizeof(name), "newmeta%u", i);
        if (n <= 0 || snapshot(name, next, (size_t)n)) {
          ok = false;
          break;
        }
      }
    explicit_bzero(old, sizeof(old));
    explicit_bzero(next, sizeof(next));
    if (!ok) {
      code = 503;
      error = "wifi_snapshot_failed";
      goto done;
    }
    unsigned char random[16];
    if (random_bytes(random, sizeof(random))) {
      code = 503;
      error = "random_unavailable";
      goto done;
    }
    memset(&tx, 0, sizeof(tx));
    tx.magic = 0x57494649;
    tx.version = 1;
    tx.mask = mask;
    tx.phase = APPLYING;
    tx.deadline = boottime_ms() + MGMT_APPLY_SECONDS * 1000u;
    memcpy(tx.owner, digest, 32);
    strcpy(tx.key, key);
    strcpy(tx.ssid[0], wanted[0]);
    strcpy(tx.ssid[1], wanted[1]);
    strcpy(tx.id, "tx_");
    hex_encode(random, sizeof(random), tx.id + 3);
    /* No live mutation precedes these synchronized snapshots and journal. */
    if ((persistent_configuration() && config_store_begin(mgmt_test ? mgmt_prefix : "/")) || save() || launch(false)) {
      tx.phase = FAILED;
      usable = false;
      (void)save();
      code = 503;
      error = "wifi_apply_unavailable";
    } else
      code = 202;
  } else {
    const char *const keys[] = {"transaction_id"};
    char id[36];
    if (json_keys(&r->json, data, keys, 1) ||
        json_string(&r->json, json_get(&r->json, data, "transaction_id"), id,
                    sizeof(id)) <= 0) {
      code = 400;
      error = "invalid_transaction";
      goto done;
    }
    if (strcmp(tx.id, id)) {
      code = 404;
      error = "transaction_not_found";
      goto done;
    }
    if (!secure_equal(digest, tx.owner, 32)) {
      code = 403;
      error = "transaction_owner_mismatch";
      goto done;
    }
    if (confirm) {
      if (tx.phase == COMMITTED)
        goto done;
      if (tx.phase == CONFIRMING) {
        int matched = confirmed_settings_match("wifi-commit-id", tx.id);
        if (matched > 0) {
          tx.phase = COMMITTED;
          usable = true;
          (void)save();
          wifi_publish_status();
        } else {
          if (!matched) rollback();
          code = 503;
          error = "durability_uncertain";
        }
        goto done;
      }
      if (tx.phase != PENDING || boottime_ms() >= tx.deadline) {
        code = 409;
        error = "confirmation_expired_or_not_ready";
        goto done;
      }
      error = commit_applied_wifi();
      if (error) code = !strcmp(error,"candidate_changed_during_confirmation") ? 409 : 503;
    } else {
      if (tx.phase == REVERTED)
        goto done;
      if (child) {
        code = 409;
        error = "transaction_busy";
        goto done;
      }
      if (tx.phase != PENDING) {
        code = 409;
        error = "transaction_not_pending";
        goto done;
      }
      rollback();
      code = 202;
    }
  }
done:
  unsigned char owner_digest[32];
  SHA256((unsigned char *)owner, strlen(owner), owner_digest);
  bool owned = *owner && secure_equal(owner_digest, tx.owner, 32);
  explicit_bzero(owner, sizeof(owner));
  if (error) {
    reply_send(fd, r->id, code, error, NULL);
    return;
  }
  if (status_json(output, sizeof(output)) < 0)
    reply_send(fd, r->id, 500, "wifi_state_unavailable", NULL);
  else {
    size_t n = strlen(output);
    if (n && n + 16 < sizeof(output))
      snprintf(output + n - 1, sizeof(output) - n + 1, ",\"owned\":%s}",
               owned ? "true" : "false");
    reply_send(fd, r->id, code, NULL, output);
  }
}

bool wifi_busy(void) {
  return child || tx.phase == PENDING || tx.phase == FAILED || tx.phase == CONFIRMING;
}
