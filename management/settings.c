/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "settings.h"
#include "config-store.h"
#include "platform.h"
#include "network.h"
#include "wireless.h"
#include "policy.h"
#include "vpn.h"
#include "administration.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define SETTINGS_DIRECTORY RUNTIME "/mgmtd/settings"
#define SETTINGS_ADAPTERS_MAX 48
#define SETTINGS_JOURNAL_MAGIC 0x53455431u

enum settings_phase {
  SETTINGS_IDLE,
  SETTINGS_APPLYING,
  SETTINGS_PENDING,
  SETTINGS_COMMITTED,
  SETTINGS_REVERTING,
  SETTINGS_REVERTED,
  SETTINGS_FAILED,
  SETTINGS_CONFIRMING
};
static const char *const phase_names[] = {
    "idle",         "applying", "pending_confirmation", "committed",
    "rolling_back", "reverted", "recovery_failed", "pending_confirmation"};
struct settings_journal {
  uint32_t magic, version, phase;
  int32_t previous_offload;
  uint64_t deadline;
  char component[32], target[64], transaction_id[36], idempotency_key[65];
  unsigned char owner[32], request_digest[32];
};
static struct settings_journal transaction;
static const struct settings_adapter *registry[SETTINGS_ADAPTERS_MAX];
static size_t registry_count;
static unsigned char revision_nonce[32];
static pid_t worker_pid;
static bool terminating_worker, healthy;

/* Implemented by the existing SSID guard. The supervisor serializes all writes.
 */
extern bool wifi_busy(void);

static bool safe_name(const char *name) {
  if (!name || !*name || strlen(name) > 63 || !strcmp(name, ".") ||
      !strcmp(name, ".."))
    return false;
  for (const unsigned char *p = (const unsigned char *)name; *p; p++)
    if (!isalnum(*p) && *p != '-' && *p != '_' && *p != '.')
      return false;
  return true;
}

int settings_read_file(const char *path, char *output, size_t capacity) {
  if (!capacity) {
    errno = EINVAL;
    return -1;
  }
  int fd = fixed_open(path, O_RDONLY | O_NONBLOCK, 0);
  if (fd < 0)
    return -1;
  struct stat st;
  if (fstat(fd, &st)) {
    int saved = errno;
    close_fd(&fd);
    errno = saved;
    return -1;
  }
  if (!S_ISREG(st.st_mode) || st.st_nlink != 1 ||
      st.st_uid != (mgmt_test ? geteuid() : 0) || (st.st_mode & 0022) ||
      st.st_size < 0 || (uint64_t)st.st_size >= capacity) {
    close_fd(&fd);
    errno = EINVAL;
    return -1;
  }
  size_t used = 0;
  while (used < (size_t)st.st_size) {
    ssize_t count = read(fd, output + used, (size_t)st.st_size - used);
    if (count < 0 && errno == EINTR)
      continue;
    if (count <= 0) {
      int saved = count < 0 ? errno : EIO;
      close_fd(&fd);
      errno = saved;
      return -1;
    }
    used += (size_t)count;
  }
  close_fd(&fd);
  output[used] = 0;
  return (int)used;
}

int settings_put(const char *directory, const char *name, const void *data,
                 size_t length, mode_t mode) {
  char path[256];
  if (!safe_name(name) || !strcmp(name, "journal") || !strcmp(name, "nonce") ||
      snprintf(path, sizeof(path), "%s/%s", directory, name) >=
          (int)sizeof(path))
    return -1;
  return platform_write(path, data, length, mode);
}

int settings_get(const char *directory, const char *name, char *output,
                 size_t capacity) {
  char path[256];
  if (!safe_name(name) || snprintf(path, sizeof(path), "%s/%s", directory,
                                   name) >= (int)sizeof(path))
    return -1;
  return settings_read_file(path, output, capacity);
}

struct snapshot_header {
  uint32_t magic, present, mode, length;
};
int settings_snapshot_file(const char *directory, const char *name,
                           const char *path) {
  char *data =
      calloc(1, sizeof(struct snapshot_header) + SETTINGS_FILE_MAX + 1);
  if (!data)
    return -1;
  struct snapshot_header header = {.magic = 0x534e5031};
  struct stat st;
  char resolved[768];
  path_name(resolved, sizeof(resolved), path);
  int result = -1;
  if (lstat(resolved, &st)) {
    if (errno != ENOENT)
      goto done;
  } else {
    int count =
        settings_read_file(path, data + sizeof(header), SETTINGS_FILE_MAX + 1);
    if (count < 0)
      goto done;
    header.present = 1;
    header.mode = (uint32_t)(st.st_mode & 0777);
    header.length = (uint32_t)count;
  }
  memcpy(data, &header, sizeof(header));
  result =
      settings_put(directory, name, data, sizeof(header) + header.length, 0600);
done:
  explicit_bzero(data, sizeof(header) + SETTINGS_FILE_MAX + 1);
  free(data);
  return result;
}

static int remove_ram_file(const char *path) {
  bool durable_etc = !strncmp(path,"/etc/",5) && !access("/run/persistent-config-v2",F_OK);
  if (mgmt_boot_restore && durable_etc) return 0;
  char directory[192];
  if (strlen(path) >= sizeof(directory))
    return -1;
  strcpy(directory, path);
  char *name = strrchr(directory, '/');
  if (!name || !name[1])
    return -1;
  *name++ = 0;
  int fd = fixed_open(directory, O_RDONLY | O_DIRECTORY, 0);
  struct stat st;
  struct statfs fs;
  int result = -1;
  if (fd >= 0 && !fstat(fd, &st) && st.st_uid == (mgmt_test ? geteuid() : 0) &&
      !(st.st_mode & 0022) && !fstatfs(fd, &fs) &&
      (mgmt_test || (unsigned long)fs.f_type == (unsigned long)TMPFS_MAGIC ||
       (unsigned long)fs.f_type == (unsigned long)RAMFS_MAGIC ||
       (durable_etc && (unsigned long)fs.f_type == 0x24051905UL))) {
    if ((!unlinkat(fd, name, 0) || errno == ENOENT) && !fsync(fd))
      result = 0;
  }
  close_fd(&fd);
  return result;
}

int settings_restore_file(const char *directory, const char *name,
                          const char *path) {
  char *data =
      calloc(1, sizeof(struct snapshot_header) + SETTINGS_FILE_MAX + 1);
  if (!data)
    return -1;
  int count =
      settings_get(directory, name, data,
                   sizeof(struct snapshot_header) + SETTINGS_FILE_MAX + 1);
  struct snapshot_header header;
  int result = -1;
  if (count < (int)sizeof(header))
    goto done;
  memcpy(&header, data, sizeof(header));
  if (header.magic != 0x534e5031 || header.present > 1 || header.mode > 0777 ||
      header.length > SETTINGS_FILE_MAX ||
      (size_t)count != sizeof(header) + header.length)
    goto done;
  result = header.present ? platform_write(path, data + sizeof(header),
                                           header.length, (mode_t)header.mode)
                          : remove_ram_file(path);
done:
  explicit_bzero(data, sizeof(header) + SETTINGS_FILE_MAX + 1);
  free(data);
  return result;
}

int settings_install(const char *directory, const char *name, const char *path,
                     mode_t mode) {
  char *data = calloc(1, SETTINGS_FILE_MAX + 1);
  if (!data)
    return -1;
  int count = settings_get(directory, name, data, SETTINGS_FILE_MAX + 1);
  int result = count < 0 ? -1 : platform_write(path, data, (size_t)count, mode);
  explicit_bzero(data, SETTINGS_FILE_MAX + 1);
  free(data);
  return result;
}

int settings_string(const struct json *json, int object, const char *key,
                    char *output, size_t capacity, bool required) {
  int token = json_get(json, object, key);
  if (token < 0 && !required) {
    if (capacity)
      output[0] = 0;
    return 0;
  }
  int count = json_string(json, token, output, capacity);
  if (count < 0 || (required && !count) || (size_t)count != strlen(output))
    return -1;
  for (int i = 0; i < count; i++)
    if ((unsigned char)output[i] < 32 || (unsigned char)output[i] == 127)
      return -1;
  return count;
}

int settings_boolean(const struct json *json, int object, const char *key,
                     bool *output) {
  int token = json_get(json, object, key);
  if (token < 0 || json->t[token].type != 'p')
    return -1;
  size_t length = (size_t)(json->t[token].end - json->t[token].start);
  const char *value = json->s + json->t[token].start;
  if (length == 4 && !memcmp(value, "true", 4)) {
    *output = true;
    return 0;
  }
  if (length == 5 && !memcmp(value, "false", 5)) {
    *output = false;
    return 0;
  }
  return -1;
}

int settings_integer(const struct json *json, int object, const char *key,
                     unsigned minimum, unsigned maximum, unsigned *output) {
  int token = json_get(json, object, key);
  uint64_t number;
  if (!json_uint(json, token, &number)) {
    if (number < minimum || number > maximum)
      return -1;
    *output = (unsigned)number;
    return 0;
  }
  char value[24], *end;
  if (settings_string(json, object, key, value, sizeof(value), true) < 0)
    return -1;
  for (char *p = value; *p; p++)
    if (!isdigit((unsigned char)*p))
      return -1;
  errno = 0;
  unsigned long parsed = strtoul(value, &end, 10);
  if (errno || *end || parsed < minimum || parsed > maximum)
    return -1;
  *output = (unsigned)parsed;
  return 0;
}

bool settings_ipv4(const char *text) {
  struct in_addr a;
  return inet_pton(AF_INET, text, &a) == 1;
}
bool settings_ipv6(const char *text) {
  struct in6_addr a;
  return inet_pton(AF_INET6, text, &a) == 1;
}
bool settings_cidr(const char *text, int family) {
  char value[INET6_ADDRSTRLEN + 5], *end;
  if (!text || strlen(text) >= sizeof(value))
    return false;
  strcpy(value, text);
  char *slash = strchr(value, '/');
  if (!slash || !slash[1])
    return false;
  *slash++ = 0;
  for (char *p = slash; *p; p++)
    if (!isdigit((unsigned char)*p))
      return false;
  errno = 0;
  unsigned long prefix = strtoul(slash, &end, 10);
  if (errno || *end)
    return false;
  return family == AF_INET ? prefix <= 32 && settings_ipv4(value)
                           : prefix <= 128 && settings_ipv6(value);
}
bool settings_hostname(const char *text) {
  size_t length = text ? strlen(text) : 0;
  if (!length || length > 253 || !isalnum((unsigned char)text[0]) ||
      !isalnum((unsigned char)text[length - 1]))
    return false;
  size_t label = 0;
  for (const unsigned char *p = (const unsigned char *)text; *p; p++) {
    if (*p == '.') {
      if (!label || label > 63)
        return false;
      label = 0;
    } else {
      if (!isalnum(*p) && *p != '-')
        return false;
      label++;
    }
  }
  return label && label <= 63;
}
bool settings_mac(const char *text) {
  if (!text || strlen(text) != 17)
    return false;
  for (unsigned i = 0; i < 17; i++)
    if (i % 3 == 2 ? text[i] != ':' : !isxdigit((unsigned char)text[i]))
      return false;
  unsigned first;
  return sscanf(text, "%2x", &first) == 1 && !(first & 1);
}
bool settings_enum(const char *value, const char *const *choices,
                   size_t count) {
  for (size_t i = 0; i < count; i++)
    if (!strcmp(value, choices[i]))
      return true;
  return false;
}
int settings_copy_json(const struct json *json, int token, char *output,
                       size_t capacity) {
  if (token < 0 || token >= json->count)
    return -1;
  size_t length = (size_t)(json->t[token].end - json->t[token].start);
  if (length >= capacity)
    return -1;
  memcpy(output, json->s + json->t[token].start, length);
  output[length] = 0;
  return (int)length;
}

static const struct settings_adapter *find_adapter(const char *component) {
  for (size_t i = 0; i < registry_count; i++)
    if (!strcmp(registry[i]->component, component))
      return registry[i];
  return NULL;
}
int settings_register_adapters(const struct settings_adapter *adapters,
                               size_t count) {
  if (count > SETTINGS_ADAPTERS_MAX - registry_count)
    return -1;
  for (size_t i = 0; i < count; i++) {
    if (!safe_name(adapters[i].component) ||
        strlen(adapters[i].component) >= sizeof(transaction.component) ||
        !adapters[i].read || !adapters[i].prepare || !adapters[i].apply ||
        find_adapter(adapters[i].component))
      return -1;
    registry[registry_count++] = &adapters[i];
  }
  return 0;
}
static int offload_mode(void) {
  char value[1024];
  int count = read_small("/proc/fc/ctrl/hwnat", value, sizeof(value));
  if (count < 0 && errno == ENOENT)
    return -1;
#ifdef MGMT_TEST
  /* A regular-file fixture cannot implement the procfs write/read protocol. */
  if (mgmt_test && count >= 2 && value[0] >= '0' && value[0] <= '5' && value[1] == '\n')
    return value[0] - '0';
#endif
  return count > 2 && value[0] >= '0' && value[0] <= '5' && value[1] == ':'
             ? value[0] - '0'
             : -2;
}
/* Read the stable adapter state without depending on the network adapter's
 * command implementation; policy-only callers also use this enforcement. */
static int sqm_active(void) {
  char state[1024]; struct json json; bool enabled;
  int n=settings_read_file(RUNTIME "/mgmtd/network-sqm.json",state,sizeof(state));
  if (n<0) return errno==ENOENT ? 0 : -1;
  if (json_parse(&json,state,(size_t)n) || settings_boolean(&json,0,"enabled",&enabled)) return -1;
  return enabled;
}
static int sqm_restore_mode(int fallback) {
  char mode[8]; int n=settings_read_file(RUNTIME "/mgmtd/network-sqm-offload",mode,sizeof(mode));
  if (n<0 && errno==ENOENT) return fallback;
  return n==2 && mode[0]>='0' && mode[0]<='5' && mode[1]=='\n' ? mode[0]-'0' : -2;
}
static int offload_set(int mode) {
  int sqm = sqm_active();
  if (sqm < 0) return -1;
  if (sqm && mode >= 0) mode = 4;
  if (mode < 0)
    return mode == -1 ? 0 : -1;
  int fd = fixed_open("/proc/fc/ctrl/hwnat", O_WRONLY, 0);
  char value[3] = {(char)('0' + mode), '\n', 0};
  if (fd < 0)
    return -1;
  int result = full_write(fd, value, 2);
  close_fd(&fd);
  return !result && offload_mode() == mode ? 0 : -1;
}
static int accelerator_read(const char *target, char *output, size_t capacity) {
  if (strcmp(target, "router"))
    return -1;
  int mode = offload_mode();
  if (mode < 0)
    return -1;
  int size = snprintf(output, capacity, "{\"mode\":%d}", mode);
  return size < 0 || (size_t)size >= capacity ? -1 : size;
}
static int accelerator_prepare(const struct json *json, int params,
                               const char *target, const char *directory) {
  const char *const keys[] = {"mode"};
  unsigned mode;
  char previous[32], candidate[32];
  if (strcmp(target, "router") || json_keys(json, params, keys, 1) ||
      settings_integer(json, params, "mode", 0, 4, &mode) ||
      (sqm_active() != 0 && mode != 4) ||
      accelerator_read(target, previous, sizeof previous) < 0)
    return -1;
  int size = snprintf(candidate, sizeof candidate, "{\"mode\":%u}", mode);
  return settings_put(directory, "accelerator-old", previous, strlen(previous),
                      0600) ||
         settings_put(directory, "accelerator-new", candidate, (size_t)size,
                      0600);
}
static int accelerator_apply(const char *target, const char *directory,
                             bool rollback) {
  char value[32];
  struct json json;
  unsigned mode;
  if (strcmp(target, "router") ||
      settings_get(directory, rollback ? "accelerator-old" : "accelerator-new",
                   value, sizeof value) < 0 ||
      json_parse(&json, value, strlen(value)) ||
      settings_integer(&json, 0, "mode", 0, rollback ? 5 : 4, &mode))
    return -1;
  return offload_set((int)mode);
}
static const struct settings_adapter accelerator_adapter = {
    "accelerator",     true, accelerator_read, accelerator_prepare,
    accelerator_apply, NULL};

int settings_offload_current(void) { return offload_mode(); }
int settings_offload_restore(int mode) { return offload_set(mode); }
int settings_offload_quiesce(void) {
  int mode = offload_mode();
  return mode == -1 ? 0 : mode >= 0 ? offload_set(4) : -1;
}

static int rotate_revision_nonce(void) {
  unsigned char next[32];
  if (random_bytes(next, sizeof(next)))
    return -1;
  int result =
      platform_write(SETTINGS_DIRECTORY "/nonce", next, sizeof(next), 0600);
  if (!result)
    memcpy(revision_nonce, next, sizeof(next));
  explicit_bzero(next, sizeof(next));
  return result;
}
static int save_journal(void) {
  return platform_write(SETTINGS_DIRECTORY "/journal", &transaction,
                        sizeof(transaction), 0600);
}
static const struct settings_adapter *active_adapter(void) {
  return find_adapter(transaction.component);
}
bool settings_busy(void) {
  return worker_pid || transaction.phase == SETTINGS_PENDING ||
         transaction.phase == SETTINGS_FAILED || transaction.phase == SETTINGS_CONFIRMING;
}

static int clear_completed_payloads(void) {
  int fd = fixed_open(SETTINGS_DIRECTORY, O_RDONLY | O_DIRECTORY, 0);
  if (fd < 0)
    return -1;
  DIR *directory = fdopendir(fd);
  if (!directory) {
    close_fd(&fd);
    return -1;
  }
  int result = 0;
  unsigned count = 0;
  struct dirent *entry;
  while ((entry = readdir(directory))) {
    if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..") ||
        !strcmp(entry->d_name, "nonce") || !strcmp(entry->d_name, "journal"))
      continue;
    struct stat state;
    if (++count > 256 ||
        fstatat(fd, entry->d_name, &state, AT_SYMLINK_NOFOLLOW) ||
        !S_ISREG(state.st_mode) ||
        state.st_uid != (mgmt_test ? geteuid() : 0) ||
        unlinkat(fd, entry->d_name, 0)) {
      result = -1;
      break;
    }
  }
  if (!result && fsync(fd))
    result = -1;
  closedir(directory);
  return result;
}

bool settings_recovery_required(void) { return !healthy; }

static int revision(const struct settings_adapter *adapter, const char *target,
                    char *revision_out, char *config, size_t capacity) {
  int length = adapter->read(target, config, capacity);
  struct json json;
  if (length < 0 || (size_t)length >= capacity ||
      json_parse(&json, config, (size_t)length))
    return -1;
  EVP_MD_CTX *hash = EVP_MD_CTX_new();
  unsigned char digest[32];
  unsigned produced = 0;
  bool ok = hash && EVP_DigestInit_ex(hash, EVP_sha256(), NULL) &&
            EVP_DigestUpdate(hash, revision_nonce, sizeof(revision_nonce)) &&
            EVP_DigestUpdate(hash, adapter->component,
                             strlen(adapter->component) + 1) &&
            EVP_DigestUpdate(hash, target, strlen(target) + 1) &&
            EVP_DigestUpdate(hash, config, (size_t)length) &&
            EVP_DigestFinal_ex(hash, digest, &produced) && produced == 32;
  EVP_MD_CTX_free(hash);
  if (!ok)
    return -1;
  strcpy(revision_out, "s-");
  hex_encode(digest, 32, revision_out + 2);
  return length;
}

static void record_failure(const char *code) {
  (void)platform_write(SETTINGS_DIRECTORY "/failure", code, strlen(code), 0600);
}

static int transaction_json(char *output, size_t capacity,
                            const char *session) {
  struct buffer b;
  buffer_init(&b, output, capacity);
  uint64_t now = boottime_ms();
  unsigned char owner[32];
  SHA256((const unsigned char *)session, strlen(session), owner);
  buffer_printf(
      &b, "{\"state\":\"%s\",\"transaction_id\":",
      phase_names[transaction.phase <= SETTINGS_CONFIRMING ? transaction.phase
                                                       : SETTINGS_FAILED]);
  buffer_string(&b, transaction.transaction_id);
  buffer_printf(&b, ",\"component\":");
  buffer_string(&b, transaction.component);
  buffer_printf(&b, ",\"target\":");
  buffer_string(&b, transaction.target);
  buffer_printf(&b,
                ",\"remaining_ms\":%llu,\"persistent\":%s,\"owned\":%s,"
                "\"confirmation_requires_admin\":true}",
                (unsigned long long)(transaction.deadline > now
                                         ? transaction.deadline - now
                                         : 0),
                persistent_configuration() ? "true" : "false",
                *session && secure_equal(owner, transaction.owner, 32)
                    ? "true"
                    : "false");
  char failure[48];
  int length = settings_read_file(SETTINGS_DIRECTORY "/failure", failure,
                                  sizeof(failure));
  if (length > 0) {
    /* Replace the final object terminator with optional diagnostic metadata. */
    if (b.used && output[b.used - 1] == '}') {
      b.used--;
      output[b.used] = 0;
    }
    buffer_printf(&b, ",\"failure\":");
    buffer_string(&b, failure);
    buffer_printf(&b, "}");
  }
  return b.failed ? -1 : (int)b.used;
}

static int launch_worker(bool rollback) {
  const struct settings_adapter *adapter = active_adapter();
  if (!adapter)
    return -1;
  char marker[768];
  path_name(marker, sizeof(marker), SETTINGS_DIRECTORY "/adapter-failure");
  if (unlink(marker) && errno != ENOENT)
    return -1;
  pid_t parent = getpid(), pid = fork();
  if (pid < 0)
    return -1;
  if (!pid) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
      _exit(125);
    prctl(PR_SET_NAME, "config-apply");
    for (int fd = 3; fd < 128; fd++)
      close(fd);
    if (!mgmt_test) {
      int group = fixed_open("/sys/fs/cgroup/management-config/cgroup.procs",
                             O_WRONLY, 0);
      char membership[32];
      int length =
          snprintf(membership, sizeof(membership), "%ld\n", (long)getpid());
      if (group < 0 || length < 0 ||
          full_write(group, membership, (size_t)length))
        _exit(125);
      close_fd(&group);
      struct __user_cap_header_struct header = {
          .version = _LINUX_CAPABILITY_VERSION_3};
      struct __user_cap_data_struct caps[2] = {{0}, {0}};
      const unsigned keep[] = {CAP_NET_ADMIN, CAP_NET_RAW};
      for (unsigned i = 0; i < 2; i++) {
        caps[keep[i] / 32].effective |= 1u << (keep[i] % 32);
        caps[keep[i] / 32].permitted |= 1u << (keep[i] % 32);
      }
      if (syscall(SYS_capset, &header, caps))
        _exit(125);
    }
    struct rlimit cpu = {15, 15};
    if (setrlimit(RLIMIT_CPU, &cpu))
      _exit(125);
    if (transaction.previous_offload >= 0 && settings_offload_quiesce())
      _exit(1);
    int replay_result = 0;
    if (rollback) {
      char replay_path[256];
      snprintf(replay_path, sizeof(replay_path), RUNTIME "/mgmtd/restore-%s-%s.json",
               transaction.component, transaction.target);
      char old_replay[SETTINGS_FILE_MAX];
      int old_length = settings_get(SETTINGS_DIRECTORY, "restore-old", old_replay,
                                    sizeof(old_replay));
      explicit_bzero(old_replay, sizeof(old_replay));
      if (old_length >= 0)
        replay_result = settings_restore_file(SETTINGS_DIRECTORY, "restore-old", replay_path);
    }
    int result = replay_result ||
        adapter->apply(transaction.target, SETTINGS_DIRECTORY, rollback);
    if (!result && rollback && transaction.previous_offload >= 0)
      result = offload_set(transaction.previous_offload);
    _exit(result ? 1 : 0);
  }
  worker_pid = pid;
  terminating_worker = false;
  transaction.phase = rollback ? SETTINGS_REVERTING : SETTINGS_APPLYING;
  transaction.deadline = boottime_ms() + MGMT_APPLY_SECONDS * 1000u;
  return 0;
}
/* Mode 4 is transaction quiescence, not the administrator's selection.
 * Accelerator transactions already applied their requested mode; other
 * forwarding changes must restore the pre-transaction mode before publishing
 * the confirmed configuration and its offload checkpoint.
 */
static int resume_confirmed_offload(void) {
  if (!strcmp(transaction.component, "accelerator")) return 0;
  int mode = transaction.previous_offload;
  if (!strcmp(transaction.component, "sqm") && sqm_active() == 0) {
    /* Only a transition out of active shaping owns the pre-SQM mode.
     * A later edit while disabled must keep the current administrator mode. */
    char prior[1024];
    struct json json;
    bool was_enabled;
    int n = settings_get(SETTINGS_DIRECTORY, "network-old-sqm", prior, sizeof(prior));
    if (n < 0 || json_parse(&json, prior, (size_t)n) ||
        settings_boolean(&json, 0, "enabled", &was_enabled))
      return -1;
    if (was_enabled)
      mode = sqm_restore_mode(mode);
  }
  return offload_set(mode);
}
static void begin_rollback(void) {
  transaction.phase = SETTINGS_REVERTING;
  transaction.deadline = boottime_ms() + MGMT_APPLY_SECONDS * 1000u;
  if (save_journal() || launch_worker(true)) {
    transaction.phase = SETTINGS_FAILED;
    transaction.deadline = 0;
    healthy = false;
    (void)save_journal();
  }
}
/* Manual and automatic confirmation share the exact same durable commit. */
static const char *commit_applied_settings(void) {
  if (resume_confirmed_offload()) {
    begin_rollback();
    return "offload_restore_failed";
  }
  char replay_path[256];
  snprintf(replay_path, sizeof(replay_path), RUNTIME "/mgmtd/restore-%s-%s.json",
           transaction.component, transaction.target);
  char replay_params[SETTINGS_FILE_MAX];
  int replay_length = settings_get(SETTINGS_DIRECTORY, "restore-params",
                                   replay_params, sizeof(replay_params));
  int replay_error = replay_length < 0 || platform_write(replay_path,
          replay_params, (size_t)replay_length, 0600);
  explicit_bzero(replay_params, sizeof(replay_params));
  transaction.phase = SETTINGS_CONFIRMING;
  transaction.deadline = 0;
  int commit_result = replay_error || save_journal() ? -1 :
      commit_confirmed_settings("settings-commit-id", transaction.transaction_id);
  if (commit_result == -2) {
    healthy = false;
    return "durability_uncertain";
  } else if (commit_result) {
    begin_rollback();
    return "confirmation_failed";
  } else {
    transaction.phase = SETTINGS_COMMITTED;
    (void)save_journal();
  }
  return NULL;
}
static unsigned settings_window(const char *component) {
  return !strcmp(component,"recovery") ? MGMT_CONFIRM_SECONDS : confirmation_seconds();
}
bool settings_reaped(pid_t pid, int status) {
  if (!worker_pid || pid != worker_pid)
    return false;
  worker_pid = 0;
  bool success =
      !terminating_worker && WIFEXITED(status) && WEXITSTATUS(status) == 0;
  if (!success) {
    char detail[48];
    int length = settings_read_file(SETTINGS_DIRECTORY "/adapter-failure",
                                    detail, sizeof(detail));
    if (!terminating_worker && length > 0 && safe_name(detail))
      record_failure(detail);
    else
      record_failure(
          transaction.phase == SETTINGS_APPLYING
              ? (terminating_worker ? "apply_timeout" : "apply_failed")
              : (terminating_worker ? "rollback_timeout" : "rollback_failed"));
    safe_log_request("mgmtd", transaction.transaction_id,
                     transaction.phase == SETTINGS_APPLYING ? "apply_failed"
                                                            : "rollback_failed",
                     WIFSIGNALED(status) ? 128u + (unsigned)WTERMSIG(status)
                     : WIFEXITED(status) ? (unsigned)WEXITSTATUS(status)
                                         : 1u,
                     0);
  }
  terminating_worker = false;
  if (transaction.phase == SETTINGS_APPLYING) {
    if (!success)
      begin_rollback();
    else {
      /* A change to the safety policy must itself be explicitly confirmed. */
      unsigned seconds = settings_window(transaction.component);
      transaction.phase = SETTINGS_PENDING;
      if (!seconds) {
        (void)commit_applied_settings();
        return true;
      }
      transaction.deadline = boottime_ms() + seconds * 1000u;
      if (save_journal())
        begin_rollback();
    }
  } else {
    transaction.phase = success ? SETTINGS_REVERTED : SETTINGS_FAILED;
    transaction.deadline = 0;
    int saved = save_journal();
    if (success && persistent_configuration() && config_store_end(mgmt_test ? mgmt_prefix : "/")) saved = -1;
    healthy = success && !saved;
  }
  return true;
}
uint64_t settings_tick(void) {
  uint64_t now = boottime_ms();
  if (worker_pid) {
    if (now >= transaction.deadline && !terminating_worker) {
      kill(worker_pid, SIGKILL);
      terminating_worker = true;
    }
    return now + 100;
  }
  if (transaction.phase == SETTINGS_PENDING && now >= transaction.deadline)
    begin_rollback();
  return worker_pid                              ? now + 100
         : transaction.phase == SETTINGS_PENDING ? transaction.deadline
                                                 : UINT64_MAX;
}
int settings_init(void) {
  if (!find_adapter("accelerator") &&
      settings_register_adapters(&accelerator_adapter, 1))
    return -1;
  healthy = false;
  char path[768];
  path_name(path, sizeof(path), SETTINGS_DIRECTORY);
  if (mkdir(path, 0700) && errno != EEXIST)
    return -1;
  int fd = fixed_open(SETTINGS_DIRECTORY, O_RDONLY | O_DIRECTORY, 0);
  struct stat st;
  struct statfs fs;
  bool valid =
      fd >= 0 && !fstat(fd, &st) && st.st_uid == (mgmt_test ? geteuid() : 0) &&
      !(st.st_mode & 0077) && !fstatfs(fd, &fs) &&
      (mgmt_test || (unsigned long)fs.f_type == (unsigned long)TMPFS_MAGIC ||
       (unsigned long)fs.f_type == (unsigned long)RAMFS_MAGIC);
  close_fd(&fd);
  if (!valid)
    return -1;
  char nonce[33];
  int count =
      settings_read_file(SETTINGS_DIRECTORY "/nonce", nonce, sizeof(nonce));
  if (count == 32)
    memcpy(revision_nonce, nonce, 32);
  else if (count >= 0 || errno != ENOENT || random_bytes(revision_nonce, 32) ||
           platform_write(SETTINGS_DIRECTORY "/nonce", revision_nonce, 32,
                          0600))
    return -1;
  explicit_bzero(nonce, sizeof(nonce));
  char saved[sizeof(transaction) + 1];
  count =
      settings_read_file(SETTINGS_DIRECTORY "/journal", saved, sizeof(saved));
  if (count >= 0) {
    if (count != (int)sizeof(transaction))
      return -1;
    memcpy(&transaction, saved, sizeof(transaction));
    explicit_bzero(saved, sizeof(saved));
    if (transaction.magic != SETTINGS_JOURNAL_MAGIC ||
        transaction.version != 1 || transaction.phase > SETTINGS_CONFIRMING ||
        transaction.previous_offload < -1 || transaction.previous_offload > 5 ||
        transaction.component[31] || transaction.target[63] ||
        transaction.transaction_id[35] || transaction.idempotency_key[64] ||
        !active_adapter())
      return -1;
    healthy = true;
    if (transaction.phase == SETTINGS_CONFIRMING) {
      int matched = confirmed_settings_match("settings-commit-id", transaction.transaction_id);
      if (matched < 0) { healthy = false; return -1; }
      if (matched) {
        transaction.phase = SETTINGS_COMMITTED;
        (void)save_journal();
      } else begin_rollback();
    } else if (transaction.phase == SETTINGS_APPLYING ||
        transaction.phase == SETTINGS_PENDING ||
        transaction.phase == SETTINGS_REVERTING ||
        transaction.phase == SETTINGS_FAILED)
      begin_rollback();
  } else if (errno != ENOENT)
    return -1;
  else
    healthy = true;
  return 0;
}
void settings_configd_died(void) {
  if (transaction.phase == SETTINGS_APPLYING && worker_pid) {
    kill(worker_pid, SIGKILL);
    terminating_worker = true;
  } else if (transaction.phase == SETTINGS_PENDING) {
    begin_rollback();
  }
}
void settings_shutdown(void) {
  if (worker_pid) {
    kill(worker_pid, SIGKILL);
    while (waitpid(worker_pid, NULL, 0) < 0 && errno == EINTR) {
    }
    worker_pid = 0;
  }
  if (transaction.phase == SETTINGS_APPLYING ||
      transaction.phase == SETTINGS_PENDING ||
      transaction.phase == SETTINGS_REVERTING) {
    const struct settings_adapter *adapter = active_adapter();
    transaction.phase = SETTINGS_REVERTING;
    (void)save_journal();
    bool ok =
        adapter &&
        (transaction.previous_offload < 0 || !settings_offload_quiesce()) &&
        !adapter->apply(transaction.target, SETTINGS_DIRECTORY, true);
    if (ok && transaction.previous_offload >= 0)
      ok = !offload_set(transaction.previous_offload);
    transaction.phase = ok ? SETTINGS_REVERTED : SETTINGS_FAILED;
    transaction.deadline = 0;
    (void)save_journal();
  }
}

static bool valid_target(const char *target) {
  if (strlen(target) > 63)
    return false;
  for (const unsigned char *p = (const unsigned char *)target; *p; p++)
    if (!isalnum(*p) && *p != '-' && *p != '_' && *p != '.' && *p != ':')
      return false;
  return true;
}
void settings_request(int fd, enum role role, const struct request *request) {
  bool read = !strcmp(request->op, "settings.read"),
       status = !strcmp(request->op, "settings.status");
  bool apply = !strcmp(request->op, "settings.apply"),
       confirm = !strcmp(request->op, "settings.confirm"),
       revert = !strcmp(request->op, "settings.revert");
  if (role != CONFIG || (!read && !status && !apply && !confirm && !revert)) {
    reply_send(fd, request->id, 403, "forbidden", NULL);
    return;
  }
  char session[65] = "";
  uint64_t expiry = 0;
  unsigned code =
      platform_authorize_until(request, !read && !status, session, &expiry);
  if (code != 200) {
    reply_send(fd, request->id, code, platform_auth_error(code), NULL);
    return;
  }
  char output[SETTINGS_RESULT_MAX], component[32], target[64], config[7168],
      current_revision[67];
  const char *error = NULL;
  char validation_error[48];
  int data = json_get(&request->json, request->payload, "data");
  if (status) {
    if (json_keys(&request->json, data, NULL, 0)) {
      code = 400;
      error = "invalid_request";
    }
    goto finish;
  }
  if (read || apply) {
    const char *const read_keys[] = {"component", "target"};
    const char *const write_keys[] = {"component", "target", "revision",
                                      "idempotency_key", "params"};
    if (json_keys(&request->json, data, apply ? write_keys : read_keys,
                  apply ? 5 : 2) ||
        settings_string(&request->json, data, "component", component,
                        sizeof(component), true) < 0 ||
        settings_string(&request->json, data, "target", target, sizeof(target),
                        false) < 0 ||
        !valid_target(target)) {
      code = 400;
      error = "invalid_settings_request";
      goto finish;
    }
    const struct settings_adapter *adapter = find_adapter(component);
    if (!adapter) {
      code = 422;
      error = "unsupported_component";
      goto finish;
    }
    unsigned window = settings_window(component);
    if (apply && expiry < boottime_ms() + (MGMT_APPLY_SECONDS + window) * 1000u) {
      code = 409;
      error = "session_near_expiry_login_again";
      goto finish;
    }
    if (revision(adapter, target, current_revision, config, sizeof(config)) <
        0) {
      code = 503;
      error = "configuration_read_failed";
      goto finish;
    }
    if (read) {
      char state[1024];
      if (transaction_json(state, sizeof(state), session) < 0) {
        code = 500;
        error = "state_unavailable";
        goto finish;
      }
      struct buffer buffer;
      buffer_init(&buffer, output, sizeof(output));
      buffer_printf(&buffer, "{\"component\":");
      buffer_string(&buffer, component);
      buffer_printf(&buffer, ",\"target\":");
      buffer_string(&buffer, target);
      buffer_printf(&buffer, ",\"revision\":");
      buffer_string(&buffer, current_revision);
      buffer_printf(&buffer, ",\"confirm_seconds\":%u,\"config\":%s,\"transaction\":%s}", window, config,
                    state);
      if (buffer.failed) {
        code = 500;
        error = "configuration_too_large";
        goto finish;
      }
      reply_send(fd, request->id, 200, NULL, output);
      explicit_bzero(session, sizeof(session));
      return;
    }
    char supplied_revision[67], key[65], params[12288];
    int params_token = json_get(&request->json, data, "params");
    if (settings_string(&request->json, data, "revision", supplied_revision,
                        sizeof(supplied_revision), true) != 66 ||
        settings_string(&request->json, data, "idempotency_key", key,
                        sizeof(key), true) < 8 ||
        !safe_name(key) ||
        settings_copy_json(&request->json, params_token, params,
                           sizeof(params)) < 0) {
      code = 422;
      error = "invalid_configuration_change";
      goto finish;
    }
    unsigned char owner[32], digest[32];
    SHA256((unsigned char *)session, strlen(session), owner);
    EVP_MD_CTX *hash = EVP_MD_CTX_new();
    unsigned produced = 0;
    bool hashed = hash && EVP_DigestInit_ex(hash, EVP_sha256(), NULL) &&
                  EVP_DigestUpdate(hash, component, strlen(component) + 1) &&
                  EVP_DigestUpdate(hash, target, strlen(target) + 1) &&
                  EVP_DigestUpdate(hash, params, strlen(params)) &&
                  EVP_DigestFinal_ex(hash, digest, &produced) && produced == 32;
    EVP_MD_CTX_free(hash);
    explicit_bzero(params, sizeof(params));
    if (!hashed) {
      code = 503;
      error = "hash_unavailable";
      goto finish;
    }
    if (!strcmp(key, transaction.idempotency_key) &&
        secure_equal(owner, transaction.owner, 32)) {
      if (!secure_equal(digest, transaction.request_digest, 32)) {
        code = 409;
        error = "idempotency_conflict";
      }
      goto finish;
    }
    if (!healthy) {
      code = 503;
      error = "configuration_recovery_required";
      goto finish;
    }
    if (settings_busy() || wifi_busy()) {
      code = 409;
      error = "transaction_busy";
      goto finish;
    }
    if (strcmp(supplied_revision, current_revision)) {
      code = 409;
      error = "revision_conflict";
      goto finish;
    }
    bool changes_forwarding = adapter->policy_sensitive;
    if (changes_forwarding && adapter->changes_forwarding)
      changes_forwarding =
          adapter->changes_forwarding(&request->json, params_token, target);
    int previous_mode = changes_forwarding ? offload_mode() : -1;
    if (previous_mode == -2) {
      code = 503;
      error = "offload_state_unknown";
      goto finish;
    }
    /* Optional snapshot names must never leak across completed transactions. */
    if (clear_completed_payloads()) {
      code = 503;
      error = "transaction_cleanup_failed";
      goto finish;
    }
    if (adapter->prepare(&request->json, params_token, target,
                         SETTINGS_DIRECTORY)) {
      code = 422;
      error = "configuration_validation_or_snapshot_failed";
      int detail_length =
          settings_read_file(SETTINGS_DIRECTORY "/adapter-failure",
                             validation_error, sizeof(validation_error));
      if (detail_length > 0 && safe_name(validation_error))
        error = validation_error;
      goto finish;
    }
    /* Keep validated parameters in RAM until explicit confirmation. The
     * durable snapshot includes only the per-adapter confirmed replay file.
     */
    char old_replay_path[256];
    snprintf(old_replay_path, sizeof(old_replay_path), RUNTIME "/mgmtd/restore-%s-%s.json",
             component, target);
    if (settings_snapshot_file(SETTINGS_DIRECTORY, "restore-old", old_replay_path)) {
      code = 503;
      error = "configuration_prepare_failed";
      goto finish;
    }
    char replay_params[SETTINGS_FILE_MAX];
    int replay_length = settings_copy_json(&request->json, params_token,
                                          replay_params, sizeof(replay_params));
    if (replay_length < 0 || settings_put(SETTINGS_DIRECTORY, "restore-params",
          replay_params, (size_t)replay_length, 0600)) {
      explicit_bzero(replay_params, sizeof(replay_params));
      code = 503;
      error = "configuration_prepare_failed";
      goto finish;
    }
    explicit_bzero(replay_params, sizeof(replay_params));
    unsigned char random[16];
    if (random_bytes(random, sizeof(random))) {
      code = 503;
      error = "random_unavailable";
      goto finish;
    }
    memset(&transaction, 0, sizeof(transaction));
    transaction.magic = SETTINGS_JOURNAL_MAGIC;
    transaction.version = 1;
    transaction.phase = SETTINGS_APPLYING;
    transaction.previous_offload = previous_mode;
    transaction.deadline = boottime_ms() + MGMT_APPLY_SECONDS * 1000u;
    strcpy(transaction.component, component);
    strcpy(transaction.target, target);
    strcpy(transaction.idempotency_key, key);
    strcpy(transaction.transaction_id, "tx_");
    hex_encode(random, 16, transaction.transaction_id + 3);
    memcpy(transaction.owner, owner, 32);
    memcpy(transaction.request_digest, digest, 32);
    if ((persistent_configuration() && config_store_begin(mgmt_test ? mgmt_prefix : "/")) || save_journal() || rotate_revision_nonce() || launch_worker(false)) {
      transaction.phase = SETTINGS_FAILED;
      healthy = false;
      (void)save_journal();
      code = 503;
      error = "configuration_apply_unavailable";
    } else
      code = 202;
  } else {
    const char *const keys[] = {"transaction_id"};
    char id[36];
    if (json_keys(&request->json, data, keys, 1) ||
        settings_string(&request->json, data, "transaction_id", id, sizeof(id),
                        true) < 0) {
      code = 400;
      error = "invalid_transaction";
      goto finish;
    }
    if (strcmp(id, transaction.transaction_id)) {
      code = 404;
      error = "transaction_not_found";
      goto finish;
    }
    /* All sessions represent the sole administrator. A new-IP login must be
     * able to confirm a LAN-address change after the cookie host changes. */
    if (confirm) {
      if (transaction.phase == SETTINGS_COMMITTED)
        goto finish;
      if (transaction.phase == SETTINGS_CONFIRMING) {
        int matched = confirmed_settings_match("settings-commit-id", transaction.transaction_id);
        if (matched > 0) {
          transaction.phase = SETTINGS_COMMITTED;
          healthy = true;
          (void)save_journal();
        } else {
          if (!matched) begin_rollback();
          code = 503;
          error = "durability_uncertain";
        }
        goto finish;
      }
      if (transaction.phase != SETTINGS_PENDING ||
          boottime_ms() >= transaction.deadline) {
        code = 409;
        error = "confirmation_not_ready_or_expired";
        goto finish;
      }
      error = commit_applied_settings();
      if (error) code = 503;
    } else {
      if (transaction.phase == SETTINGS_REVERTED)
        goto finish;
      if (worker_pid || (transaction.phase != SETTINGS_PENDING &&
                         transaction.phase != SETTINGS_FAILED)) {
        code = 409;
        error = "transaction_not_pending";
        goto finish;
      }
      begin_rollback();
      code = 202;
    }
  }
finish:
  if (error)
    reply_send(fd, request->id, code, error, NULL);
  else if (transaction_json(output, sizeof(output), session) < 0)
    reply_send(fd, request->id, 500, "state_unavailable", NULL);
  else
    reply_send(fd, request->id, code, NULL, output);
  explicit_bzero(session, sizeof(session));
  explicit_bzero(output, sizeof(output));
  explicit_bzero(config, sizeof(config));
}

/* Apply confirmed declarative configuration before dependent services start.
 * Each adapter keeps its existing schema and fixed executable allowlist.
 */
int tailscale_boot_restore(void);
int tailscale_boot_start(void);
/* Restore only the uplink before the DHCP worker is released. Remaining
 * adapters and policy still complete before forwarding is enabled.
 */
int settings_boot_restore_uplink(void) {
  if (prepare_runtime() ||
      settings_register_adapters(network_adapters, network_adapters_count)) return -1;
  mgmt_boot_restore = true;
  int result = -1;
  int initial_mode = offload_mode();
  char resume_mode[2] = {(char)('0' + initial_mode), '\n'};
  if (initial_mode < 0 || initial_mode > 5 ||
      settings_put(RUNTIME "/mgmtd", "uplink-offload-mode", resume_mode, sizeof(resume_mode), 0600) ||
      settings_offload_quiesce()) goto out;
  const char *const components[] = {"wan", "ipv6"};
  for (unsigned i = 0; i < 2; i++) {
    char record[256], directory[256], full[768], parameters[SETTINGS_FILE_MAX];
    snprintf(record, sizeof(record), RUNTIME "/mgmtd/restore-%s-router.json", components[i]);
    int length = settings_read_file(record, parameters, sizeof(parameters));
    if (length < 0 && errno == ENOENT) continue;
    struct json json;
    if (length < 0 || json_parse(&json, parameters, (size_t)length)) goto out;
    snprintf(directory, sizeof(directory), RUNTIME "/mgmtd/uplink-%u", i);
    path_name(full, sizeof(full), directory);
    if (mkdir(full, 0700) && errno != EEXIST) goto out;
    const struct settings_adapter *adapter = find_adapter(components[i]);
    int prepared = adapter ? adapter->prepare(&json, 0, "router", directory) : -1;
    explicit_bzero(parameters, sizeof(parameters));
    if (prepared || adapter->apply("router", directory, false)) goto out;
  }
  result = settings_put(RUNTIME "/mgmtd", "uplink-restored", "1", 1, 0600);
out:
  mgmt_boot_restore = false;
  return result;
}
static int boot_record(unsigned i, const char *component, const char *target,
                       bool prepare_only) {
  char parameters[SETTINGS_FILE_MAX];
  char record[256], directory[256], full[768];
  snprintf(record, sizeof(record), RUNTIME "/mgmtd/restore-%s-%s.json",
           component, target);
  int length = settings_read_file(record, parameters, sizeof(parameters));
  if (length < 0 && errno == ENOENT) return 0;
  struct json json;
  if (length < 0 || json_parse(&json, parameters, (size_t)length)) return -1;
  snprintf(directory, sizeof(directory), RUNTIME "/mgmtd/boot-%u", i);
  path_name(full, sizeof(full), directory);
  if (mkdir(full, 0700) && errno != EEXIST) return -1;
  const struct settings_adapter *adapter = find_adapter(component);
  uint64_t started=boottime_ms();
  safe_log("boot",component,100,0);
  if (!adapter || adapter->prepare(&json, 0, target, directory)) return -1;
  if (!strcmp(component, "wifi") &&
      settings_put(directory, "wifi-mask", "3", 1, 0600)) return -1;
  if (!prepare_only && adapter->apply(target, directory, false)) return -1;
  safe_log("boot",prepare_only ? "radio-prepare" : component,200,boottime_ms()-started);
  explicit_bzero(parameters, sizeof(parameters));
  return 0;
}

/* The uplink transaction has already created and validated the runtime
 * directories. This process only probes capabilities and prepares candidates
 * in private RAM. Never bring up an interface before the bridges exist. */
enum { BOOT_RADIO_FIRST = 5 };
static int prepare_radios(unsigned first) {
  const char *record = RUNTIME "/mgmtd/restore-radio-r5.json";
  char path[768];
  path_name(path, sizeof(path), record);
  if (access(path, F_OK) && errno == ENOENT)
    return boot_record(first, "radio", "r24", true);
  pid_t parent = getpid(), worker = fork();
  if (!worker) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent) _exit(1);
    _exit(boot_record(first + 1, "radio", "r5", true) ? 1 : 0);
  }
  int result = boot_record(first, "radio", "r24", true);
  if (worker < 0)
    return result ? -1 : boot_record(first + 1, "radio", "r5", true);
  int status;
  pid_t done;
  do { done = waitpid(worker, &status, 0); } while (done < 0 && errno == EINTR);
  return result || done != worker || !WIFEXITED(status) || WEXITSTATUS(status) ? -1 : 0;
}

int settings_boot_prepare_radios(void) {
  char ready[2];
  if (settings_read_file(RUNTIME "/mgmtd/uplink-restored", ready, sizeof(ready)) != 1 ||
      ready[0] != '1' ||
      settings_register_adapters(wireless_adapters, wireless_adapter_count))
    return -1;
  mgmt_boot_restore = true;
  int rc = prepare_radios(BOOT_RADIO_FIRST);
  mgmt_boot_restore = false;
  return rc;
}

static int apply_radios(unsigned first) {
  const struct settings_adapter *adapter = find_adapter("radio");
  if (!adapter) return -1;
  for (unsigned band = 0; band < 2; band++) {
    const char *target = band ? "r5" : "r24";
    char file[256], path[768], directory[256];
    snprintf(file, sizeof(file), RUNTIME "/mgmtd/restore-radio-%s.json", target);
    path_name(path, sizeof(path), file);
    if (access(path, F_OK) && errno == ENOENT) continue;
    snprintf(directory, sizeof(directory), RUNTIME "/mgmtd/boot-%u", first + band);
    uint64_t started = boottime_ms();
    if (adapter->apply(target, directory, false)) return -1;
    safe_log("boot", band ? "radio-apply-5" : "radio-apply-24", 200, boottime_ms() - started);
  }
  return 0;
}

int settings_boot_restore(bool radios_prepared) {
  static const struct { const char *component, *target; } order[] = {
    {"zone", "home"}, {"zone", "iot"}, {"zone", "guest"},
    {"wan", "router"}, {"ipv6", "router"},
    {"radio", "r24"}, {"radio", "r5"},
    {"wifi", "home"}, {"wifi", "iot"}, {"wifi", "guest"},
    {"__vpn", ""}, {"routes", "router"},
    {"dns", "router"}, {"sqm", "router"}
  };
  if (prepare_runtime() ||
      settings_register_adapters(network_adapters, network_adapters_count) ||
      settings_register_adapters(wireless_adapters, wireless_adapter_count) ||
      settings_register_adapters(administration_adapters, administration_adapters_count) ||
      settings_register_adapters(&accelerator_adapter, 1)) return -1;
  mgmt_boot_restore = true;
  int previous_mode = offload_mode();
  char early_mode[4];
  int early_length = read_small(RUNTIME "/mgmtd/uplink-offload-mode", early_mode, sizeof(early_mode));
  if (early_length == 2 && early_mode[0] >= '0' && early_mode[0] <= '5' && early_mode[1] == '\n')
    previous_mode = early_mode[0] - '0';
  else if (early_length >= 0 || errno != ENOENT) return -1;
  if (settings_offload_quiesce()) return -1;
  if (!mgmt_test && !access("/run/router-mgmt/boot-replay", F_OK)) {
    uint64_t started = boottime_ms();
    if (tailscale_boot_start()) return -1;
    safe_log("boot", "tailscale-start", 200, boottime_ms() - started);
  }
  char parameters[SETTINGS_FILE_MAX];
  for (unsigned i = 0; i < sizeof(order) / sizeof(order[0]); i++) {
    if (!strcmp(order[i].component, "__vpn")) {
      /* Wireless/zone state is now final. Release LAN-only services in
       * parallel with VPN/policy replay; the boot forwarding guard remains. */
      if (!mgmt_test && !access("/run/router-mgmt/boot-replay",F_OK)) {
        char output[256];
        const char *const start[]={"/bin/sh","/etc/s6/scripts/boot-local-services",NULL};
        if(platform_run(start,NULL,0,output,sizeof(output),10000)<0)return -1;
      }
      uint64_t started = boottime_ms();
      if (vpn_boot_restore()) return -1;
      safe_log("boot", "wireguard", 200, boottime_ms() - started);
      started = boottime_ms();
      if (tailscale_boot_restore()) return -1;
      safe_log("boot", "tailscale", 200, boottime_ms() - started);
      continue;
    }
    if (!strcmp(order[i].component, "wan") || !strcmp(order[i].component, "ipv6")) {
      char restored[2];
      int ready = settings_read_file(RUNTIME "/mgmtd/uplink-restored", restored, sizeof(restored));
      if (ready == 1 && restored[0] == '1') continue;
      if (ready >= 0 || errno != ENOENT) return -1;
    }
    /* Read the independent 5 GHz PHY and validate its saved settings while
     * restoring 2.4 GHz. Keep mutations serialized by the radio lock. */
    if (!strcmp(order[i].component, "radio") && !strcmp(order[i].target, "r24") &&
        i + 1 < sizeof(order) / sizeof(order[0]) &&
        !strcmp(order[i+1].component, "radio") && !strcmp(order[i+1].target, "r5")) {
      if (i != BOOT_RADIO_FIRST || (!radios_prepared && prepare_radios(i)) ||
          apply_radios(i)) return -1;
      ++i;
      continue;
    }
    if (boot_record(i, order[i].component, order[i].target, false)) return -1;
  }
  mgmt_boot_restore = false;
  uint64_t policy_started = boottime_ms();
  if (policy_reconcile_boot()) return -1;
  safe_log("boot", "policy", 200, boottime_ms() - policy_started);
  int saved_mode = previous_mode;
  int length = settings_read_file(RUNTIME "/mgmtd/restore-accelerator-router.json",
                                  parameters, sizeof(parameters));
  if (length >= 0) {
    struct json json;
    unsigned mode;
    if (json_parse(&json, parameters, (size_t)length) ||
        settings_integer(&json, 0, "mode", 0, 4, &mode)) return -1;
    saved_mode = (int)mode;
  } else if (errno != ENOENT) return -1;
  int mode_length = read_small(RUNTIME "/mgmtd/confirmed-offload-mode",parameters,sizeof(parameters));
  if (mode_length == 2 && parameters[0] >= '0' && parameters[0] <= '5' && parameters[1] == '\n')
    saved_mode = parameters[0] - '0';
  else if (mode_length >= 0 || errno != ENOENT) return -1;
  explicit_bzero(parameters, sizeof(parameters));
  if (saved_mode >= 0 && offload_set(saved_mode)) return -1;
  /* A saved tuning preference must never prevent WAN or SSH recovery.
   * Turbo is always a one-boot opt-in. Replay only the ordinary policy. */
  length=settings_read_file(RUNTIME "/mgmtd/restore-performance-router.json",
                            parameters,sizeof(parameters));
  if(length>0){
    struct json json;
    bool boost;
    const char *dir=RUNTIME "/mgmtd/boot-performance";
    char full[768];path_name(full,sizeof(full),dir);
    const struct settings_adapter *cpu=find_adapter("performance");
    if(json_parse(&json,parameters,(size_t)length)||
       settings_boolean(&json,0,"boost",&boost)||!cpu)
      safe_log("boot","performance-invalid",422,0);
    else if(!boost){
      if((mkdir(full,0700)&&errno!=EEXIST)||cpu->prepare(&json,0,"router",dir))
        safe_log("boot","performance-unavailable",503,0);
      else if(cpu->apply("router",dir,false)){
        int failed=cpu->apply("router",dir,true);
        safe_log("boot","performance-restore",failed?500:409,0);
      }
    }
  }
  mgmt_boot_restore = false;
  return 0;
}
