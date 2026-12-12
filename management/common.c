/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "common.h"
#include "config-store.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/vfs.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <syslog.h>
#include <unistd.h>

const char *const role_names[ROLES] = {"mgmtd", "webd", "authd", "statsd",
                                       "configd"};
char mgmt_prefix[256], mgmt_executable[512] = EXECUTABLE,
                       worker_executable[512] = WORKER_EXEC;
bool mgmt_test;
bool mgmt_boot_restore;
int mgmt_notify_fd = -1;

static void skip(const char *s, size_t len, size_t *p) {
  while (*p < len &&
         (s[*p] == ' ' || s[*p] == '\r' || s[*p] == '\n' || s[*p] == '\t'))
    ++*p;
}
static int hexval(unsigned char c) {
  return c >= '0' && c <= '9'   ? c - '0'
         : c >= 'a' && c <= 'f' ? c - 'a' + 10
         : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                : -1;
}
static int codepoint(const char *s, size_t end, size_t *p, uint32_t *value) {
  if (*p >= end)
    return -1;
  unsigned char c = (unsigned char)s[(*p)++];
  uint32_t cp = c;
  if (c == '\\') {
    if (*p >= end)
      return -1;
    c = (unsigned char)s[(*p)++];
    switch (c) {
    case '"':
    case '\\':
    case '/':
      cp = c;
      break;
    case 'b':
      cp = 8;
      break;
    case 'f':
      cp = 12;
      break;
    case 'n':
      cp = 10;
      break;
    case 'r':
      cp = 13;
      break;
    case 't':
      cp = 9;
      break;
    case 'u': {
      cp = 0;
      for (unsigned i = 0; i < 4; i++) {
        if (*p >= end || hexval((unsigned char)s[*p]) < 0)
          return -1;
        cp = (cp << 4) | (unsigned)hexval((unsigned char)s[(*p)++]);
      }
      if (cp >= 0xd800 && cp <= 0xdbff) {
        if (end - *p < 6 || s[*p] != '\\' || s[*p + 1] != 'u')
          return -1;
        *p += 2;
        uint32_t lo = 0;
        for (unsigned i = 0; i < 4; i++) {
          if (hexval((unsigned char)s[*p]) < 0)
            return -1;
          lo = (lo << 4) | (unsigned)hexval((unsigned char)s[(*p)++]);
        }
        if (lo < 0xdc00 || lo > 0xdfff)
          return -1;
        cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
      } else if (cp >= 0xdc00 && cp <= 0xdfff)
        return -1;
      break;
    }
    default:
      return -1;
    }
  } else if (c < 0x20 || c == '"')
    return -1;
  else if (c >= 0x80) {
    unsigned more;
    uint32_t min;
    if (c >= 0xc2 && c <= 0xdf) {
      more = 1;
      cp = c & 31;
      min = 0x80;
    } else if (c >= 0xe0 && c <= 0xef) {
      more = 2;
      cp = c & 15;
      min = 0x800;
    } else if (c >= 0xf0 && c <= 0xf4) {
      more = 3;
      cp = c & 7;
      min = 0x10000;
    } else
      return -1;
    for (unsigned i = 0; i < more; i++) {
      if (*p >= end || ((unsigned char)s[*p] & 0xc0) != 0x80)
        return -1;
      cp = (cp << 6) | ((unsigned char)s[(*p)++] & 63);
    }
    if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
      return -1;
  }
  *value = cp;
  return 0;
}
int json_string(const struct json *j, int t, char *dst, size_t cap) {
  if (t < 0 || t >= j->count || j->t[t].type != 's')
    return -1;
  size_t p = (size_t)j->t[t].start, n = 0, end = (size_t)j->t[t].end;
  while (p < end) {
    uint32_t cp;
    unsigned char bytes[4];
    unsigned len;
    if (codepoint(j->s, end, &p, &cp) || !cp)
      return -1;
    if (cp < 0x80) {
      bytes[0] = (unsigned char)cp;
      len = 1;
    } else if (cp < 0x800) {
      bytes[0] = 0xc0 | (cp >> 6);
      bytes[1] = 0x80 | (cp & 63);
      len = 2;
    } else if (cp < 0x10000) {
      bytes[0] = 0xe0 | (cp >> 12);
      bytes[1] = 0x80 | ((cp >> 6) & 63);
      bytes[2] = 0x80 | (cp & 63);
      len = 3;
    } else {
      bytes[0] = 0xf0 | (cp >> 18);
      bytes[1] = 0x80 | ((cp >> 12) & 63);
      bytes[2] = 0x80 | ((cp >> 6) & 63);
      bytes[3] = 0x80 | (cp & 63);
      len = 4;
    }
    if (dst) {
      if (n + len >= cap)
        return -2;
      memcpy(dst + n, bytes, len);
    }
    n += len;
  }
  if (dst)
    dst[n] = 0;
  return (int)n;
}
static int parse_value(struct json *j, size_t *p, unsigned depth) {
  if (depth > 16 || j->count >= MGMT_JSON_TOKENS)
    return -1;
  skip(j->s, j->len, p);
  if (*p >= j->len)
    return -1;
  int t = j->count++;
  struct json_token *tok = &j->t[t];
  tok->start = (int)*p;
  tok->count = 0;
  char c = j->s[*p];
  if (c == '{' || c == '[') {
    tok->type = c;
    ++*p;
    skip(j->s, j->len, p);
    char closing = c == '{' ? '}' : ']';
    while (*p < j->len && j->s[*p] != closing) {
      if (tok->count) {
        if (j->s[(*p)++] != ',')
          return -1;
        skip(j->s, j->len, p);
      }
      if (c == '{') {
        if (*p >= j->len || j->s[*p] != '"')
          return -1;
        int key = parse_value(j, p, depth + 1);
        if (key < 0)
          return -1;
        char name[128];
        if (json_string(j, key, name, sizeof(name)) < 0)
          return -1;
        for (int old = t + 1; old < key; old = j->t[j->t[old].next].next) {
          char prev[128];
          if (json_string(j, old, prev, sizeof(prev)) < 0 ||
              !strcmp(prev, name))
            return -1;
        }
        skip(j->s, j->len, p);
        if (*p >= j->len || j->s[(*p)++] != ':')
          return -1;
      }
      if (parse_value(j, p, depth + 1) < 0)
        return -1;
      ++tok->count;
      skip(j->s, j->len, p);
    }
    if (*p >= j->len || j->s[(*p)++] != closing)
      return -1;
    tok->end = (int)*p;
  } else if (c == '"') {
    tok->type = 's';
    tok->start = (int)++*p;
    while (*p < j->len && j->s[*p] != '"') {
      uint32_t cp;
      if (codepoint(j->s, j->len, p, &cp) || !cp)
        return -1;
    }
    if (*p >= j->len)
      return -1;
    tok->end = (int)(*p)++;
  } else {
    tok->type = 'p';
    size_t start = *p;
    while (*p < j->len && !strchr(" ,]}\r\n\t", j->s[*p]))
      ++*p;
    tok->end = (int)*p;
    size_t n = *p - start;
    if (!((n == 4 && !memcmp(j->s + start, "true", 4)) ||
          (n == 5 && !memcmp(j->s + start, "false", 5)) ||
          (n == 4 && !memcmp(j->s + start, "null", 4)))) {
      size_t q = start;
      if (q < *p && j->s[q] == '-')
        ++q;
      if (q == *p || !isdigit((unsigned char)j->s[q]))
        return -1;
      if (j->s[q] == '0')
        ++q;
      else
        while (q < *p && isdigit((unsigned char)j->s[q]))
          ++q;
      if (q < *p && j->s[q] == '.') {
        ++q;
        size_t b = q;
        while (q < *p && isdigit((unsigned char)j->s[q]))
          ++q;
        if (q == b)
          return -1;
      }
      if (q < *p && (j->s[q] == 'e' || j->s[q] == 'E')) {
        ++q;
        if (q < *p && (j->s[q] == '+' || j->s[q] == '-'))
          ++q;
        size_t b = q;
        while (q < *p && isdigit((unsigned char)j->s[q]))
          ++q;
        if (q == b)
          return -1;
      }
      if (q != *p)
        return -1;
    }
  }
  tok->next = j->count;
  return t;
}
int json_parse(struct json *j, const char *s, size_t len) {
  memset(j, 0, sizeof(*j));
  j->s = s;
  j->len = len;
  if (!len || len > MGMT_BODY_MAX || memchr(s, 0, len))
    return -1;
  size_t p = 0;
  if (parse_value(j, &p, 0) < 0)
    return -1;
  skip(s, len, &p);
  return p == len ? 0 : -1;
}
int json_get(const struct json *j, int object, const char *key) {
  if (object < 0 || object >= j->count || j->t[object].type != '{')
    return -1;
  for (int t = object + 1; t < j->t[object].next;) {
    char name[128];
    if (json_string(j, t, name, sizeof(name)) < 0)
      return -1;
    int value = j->t[t].next;
    if (!strcmp(name, key))
      return value;
    t = j->t[value].next;
  }
  return -1;
}
int json_keys(const struct json *j, int object, const char *const *keys,
              size_t count) {
  if (object < 0 || object >= j->count || j->t[object].type != '{' ||
      j->t[object].count != (int)count)
    return -1;
  for (size_t i = 0; i < count; i++)
    if (json_get(j, object, keys[i]) < 0)
      return -1;
  return 0;
}
int json_uint(const struct json *j, int t, uint64_t *v) {
  if (t < 0 || t >= j->count || j->t[t].type != 'p')
    return -1;
  uint64_t n = 0;
  for (int p = j->t[t].start; p < j->t[t].end; p++) {
    unsigned char c = (unsigned char)j->s[p];
    if (c < '0' || c > '9' || n > (UINT64_MAX - (c - '0')) / 10)
      return -1;
    n = n * 10 + (c - '0');
  }
  *v = n;
  return 0;
}
void buffer_init(struct buffer *b, char *s, size_t n) {
  *b = (struct buffer){.s = s, .capacity = n};
  if (n)
    s[0] = 0;
}
void buffer_printf(struct buffer *b, const char *fmt, ...) {
  if (b->failed)
    return;
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(b->s + b->used, b->capacity - b->used, fmt, ap);
  va_end(ap);
  /* Only opt-in heap buffers may grow. Fixed IPC buffers keep their limits. */
  if (n >= 0 && b->growth_limit > b->capacity &&
      (size_t)n >= b->capacity - b->used &&
      (size_t)n < b->growth_limit - b->used) {
    size_t capacity = b->capacity;
    while (capacity <= b->used + (size_t)n)
      capacity = capacity > b->growth_limit / 2 ? b->growth_limit : capacity * 2;
    char *larger = realloc(b->s, capacity);
    if (!larger) { b->failed = true; return; }
    b->s = larger;
    b->capacity = capacity;
    va_start(ap, fmt);
    n = vsnprintf(b->s + b->used, capacity - b->used, fmt, ap);
    va_end(ap);
  }
  if (n < 0 || (size_t)n >= b->capacity - b->used)
    b->failed = true;
  else
    b->used += (size_t)n;
}
void buffer_string(struct buffer *b, const char *s) {
  buffer_printf(b, "\"");
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    if (*p == '"' || *p == '\\')
      buffer_printf(b, "\\%c", *p);
    else if (*p < 32)
      buffer_printf(b, "\\u%04x", *p);
    else
      buffer_printf(b, "%c", *p);
  }
  buffer_printf(b, "\"");
}
uint64_t boottime_ms(void) {
  struct timespec t;
  if (clock_gettime(CLOCK_BOOTTIME, &t))
    abort();
  return (uint64_t)t.tv_sec * 1000 + (unsigned)t.tv_nsec / 1000000;
}
int random_bytes(void *dst, size_t n) {
  unsigned char *p = dst;
  while (n) {
    ssize_t r = getrandom(p, n, 0);
    if (r < 0 && errno == EINTR)
      continue;
    if (r <= 0)
      return -1;
    p += r;
    n -= (size_t)r;
  }
  return 0;
}
void hex_encode(const unsigned char *p, size_t n, char *out) {
  static const char h[] = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    out[i * 2] = h[p[i] >> 4];
    out[i * 2 + 1] = h[p[i] & 15];
  }
  out[n * 2] = 0;
}
int hex_decode(const char *s, size_t n, unsigned char *out) {
  if (strlen(s) != n * 2)
    return -1;
  for (size_t i = 0; i < n; i++) {
    int a = hexval((unsigned char)s[i * 2]),
        b = hexval((unsigned char)s[i * 2 + 1]);
    if (a < 0 || b < 0)
      return -1;
    out[i] = (unsigned char)(a * 16 + b);
  }
  return 0;
}
bool secure_equal(const void *a, const void *b, size_t n) {
  const volatile unsigned char *x = a, *y = b;
  unsigned char diff = 0;
  for (size_t i = 0; i < n; i++)
    diff |= x[i] ^ y[i];
  return !diff;
}
void path_name(char *out, size_t n, const char *fixed) {
  if (snprintf(out, n, "%s%s", mgmt_prefix, fixed) >= (int)n)
    abort();
}
int fixed_open(const char *p, int flags, mode_t mode) {
  char path[768];
  path_name(path, sizeof(path), p);
  return open(path, flags | O_NOFOLLOW | O_CLOEXEC, mode);
}
void close_fd(int *fd) {
  int old = *fd;
  *fd = -1;
  if (old >= 0)
    (void)close(old);
}
int full_write(int fd, const void *buf, size_t n) {
  const char *p = buf;
  while (n) {
    ssize_t r = write(fd, p, n);
    if (r < 0 && errno == EINTR)
      continue;
    if (r <= 0)
      return -1;
    p += r;
    n -= (size_t)r;
  }
  return 0;
}
int atomic_write(int dir, const char *name, const void *buf, size_t n,
                 mode_t mode) {
  unsigned char random[8];
  char hex[17], tmp[80];
  int fd = -1, ret = -1;
  bool renamed = false, created = false;
  if (random_bytes(random, sizeof(random)))
    return -1;
  hex_encode(random, sizeof(random), hex);
  if (snprintf(tmp, sizeof(tmp), ".new-%s", hex) >= (int)sizeof(tmp))
    return -1;
  fd = openat(dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
              mode);
  created = fd >= 0;
  if (fd < 0 || fchmod(fd, mode) || full_write(fd, buf, n) || fsync(fd))
    goto out;
  int closing = fd;
  fd = -1;
  if (close(closing))
    goto out;
  if (renameat(dir, tmp, dir, name))
    goto out;
  renamed = true;
  if (fsync(dir)) {
    ret = -2;
    goto out;
  }
  ret = 0;
out:
  close_fd(&fd);
  if (created && !renamed)
    (void)unlinkat(dir, tmp, 0);
  return ret;
}
uid_t role_uid(enum role r) {
  return mgmt_test     ? geteuid()
         : r == WEB    ? 2100
         : r == AUTH   ? 2101
         : r == STATS  ? 2102
         : r == CONFIG ? 2103
                       : 0;
}
int read_small(const char *p, char *out, size_t n) {
  int fd = fixed_open(p, O_RDONLY | O_NONBLOCK, 0);
  if (fd < 0)
    return -1;
  ssize_t r = read(fd, out, n - 1);
  close_fd(&fd);
  if (r < 0)
    return -1;
  out[r] = 0;
  return (int)r;
}
enum role identify_peer(int fd) {
  struct ucred c;
  socklen_t n = sizeof(c);
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &c, &n) || n != sizeof(c))
    return UNAUTHORIZED;
  char roles[512];
  if (read_small(RUNTIME "/roles", roles, sizeof(roles)) > 0) {
    char *save;
    for (char *l = strtok_r(roles, "\n", &save); l;
         l = strtok_r(NULL, "\n", &save)) {
      unsigned r;
      long pid;
      if (sscanf(l, "%u %ld", &r, &pid) == 2 && r < ROLES && pid == c.pid &&
          c.uid == role_uid((enum role)r))
        return (enum role)r;
    }
  }
  if (c.uid == (mgmt_test ? geteuid() : 0))
    return ADMIN;
  return UNAUTHORIZED;
}
int ipc_selftest(void) {
  struct sigaction disposition = {.sa_handler = SIG_DFL};
  sigemptyset(&disposition.sa_mask);
  if (sigaction(SIGCHLD, &disposition, NULL))
    return -1;
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
    return -1;
  int ret = 0;
  for (unsigned i = 0; i < 2; i++) {
    struct ucred c;
    socklen_t n = sizeof(c);
    if (getsockopt(pair[i], SOL_SOCKET, SO_PEERCRED, &c, &n) ||
        n != sizeof(c) || c.uid != geteuid() || c.pid != getpid() ||
        c.gid != getegid())
      ret = -1;
  }
  close(pair[0]);
  close(pair[1]);
  if (ret)
    return ret;
  /* A connected peer must reflect connect-time identity after a fork/drop,
   * unlike a socketpair whose credentials describe its original creator. */
  int listener =
      socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (listener < 0)
    return -1;
  struct sockaddr_un address = {.sun_family = AF_UNIX};
  snprintf(address.sun_path + 1, sizeof(address.sun_path) - 1,
           "router-mgmt-selftest-%ld", (long)getpid());
  socklen_t length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 +
                                 strlen(address.sun_path + 1));
  if (bind(listener, (void *)&address, length) || listen(listener, 1)) {
    close(listener);
    return -1;
  }
  pid_t child = fork();
  if (!child) {
    close(listener);
    if (!mgmt_test && (setgroups(0, NULL) || setgid(2100) || setuid(2100)))
      _exit(2);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0 || connect(fd, (void *)&address, length))
      _exit(2);
    close(fd);
    _exit(0);
  }
  if (child < 0) {
    close(listener);
    return -1;
  }
  struct pollfd ready = {.fd = listener, .events = POLLIN};
  if (poll(&ready, 1, 1000) <= 0)
    ret = -1;
  int fd =
      ret ? -1 : accept4(listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
  if (fd < 0)
    ret = -1;
  else {
    struct ucred c;
    socklen_t n = sizeof(c);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &c, &n) || n != sizeof(c) ||
        c.pid != child || c.uid != (mgmt_test ? geteuid() : 2100) ||
        c.gid != (mgmt_test ? getegid() : 2100))
      ret = -1;
    close(fd);
  }
  close(listener);
  if (ret)
    kill(child, SIGKILL);
  int status = 0;
  while (waitpid(child, &status, 0) < 0 && errno == EINTR)
    ;
  if (!WIFEXITED(status) || WEXITSTATUS(status))
    ret = -1;
  return ret;
}
static void socket_path(enum role r, char *out, size_t n) {
  char fixed[96];
  snprintf(fixed, sizeof(fixed), RUNTIME "/%s/control.sock", role_names[r]);
  path_name(out, n, fixed);
}
int ipc_listen(enum role r) {
  static int held_lock = -1;
  char lockpath[128];
  snprintf(lockpath, sizeof(lockpath), RUNTIME "/%s/lock", role_names[r]);
  held_lock = fixed_open(lockpath, O_RDWR | O_CREAT, 0600);
  if (held_lock < 0 || flock(held_lock, LOCK_EX | LOCK_NB))
    return -1;
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  socket_path(r, a.sun_path, sizeof(a.sun_path));
  int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0)
    return -1;
  (void)unlink(a.sun_path);
  if (bind(fd, (struct sockaddr *)&a, sizeof(a)) ||
      (!mgmt_test && chown(a.sun_path, (uid_t)-1, 2100)) ||
      chmod(a.sun_path, 0660) || listen(fd, 16)) {
    close_fd(&fd);
    return -1;
  }
  return fd;
}
int ipc_connect(enum role r) {
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  socket_path(r, a.sun_path, sizeof(a.sun_path));
  int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0)
    return -1;
  if (connect(fd, (struct sockaddr *)&a, sizeof(a))) {
    close_fd(&fd);
    return -1;
  }
  return fd;
}
int ipc_request(char *out, size_t cap, const char *id, const char *op,
                const char *payload) {
  struct buffer b;
  buffer_init(&b, out, cap);
  buffer_printf(&b, "{\"version\":1,\"request_id\":");
  buffer_string(&b, id);
  buffer_printf(&b, ",\"op\":");
  buffer_string(&b, op);
  buffer_printf(&b, ",\"payload\":%s}", payload);
  return b.failed ? -1 : (int)b.used;
}
int request_parse(struct request *r, const char *s, size_t n) {
  static const char *const keys[] = {"version", "request_id", "op", "payload"};
  uint64_t v;
  if (n > MGMT_IPC_MAX || json_parse(&r->json, s, n) ||
      json_keys(&r->json, 0, keys, 4) ||
      json_uint(&r->json, json_get(&r->json, 0, "version"), &v) || v != 1)
    return -1;
  if (json_string(&r->json, json_get(&r->json, 0, "request_id"), r->id,
                  sizeof(r->id)) <= 0 ||
      json_string(&r->json, json_get(&r->json, 0, "op"), r->op,
                  sizeof(r->op)) <= 0)
    return -1;
  for (const char *p = r->id; *p; p++)
    if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-' && *p != '.')
      return -1;
  r->payload = json_get(&r->json, 0, "payload");
  return r->json.t[r->payload].type == '{' ? 0 : -1;
}
int ipc_response(char *out, size_t cap, const char *id, unsigned status,
                 const char *code, const char *result) {
  struct buffer b;
  buffer_init(&b, out, cap);
  buffer_printf(&b, "{\"version\":1,\"request_id\":");
  buffer_string(&b, id);
  buffer_printf(&b, ",\"status\":%u,\"ok\":%s,", status,
                status < 400 ? "true" : "false");
  if (status < 400)
    buffer_printf(&b, "\"result\":%s}", result ? result : "{}");
  else {
    buffer_printf(&b, "\"error\":{\"code\":");
    buffer_string(&b, code ? code : "backend_unavailable");
    buffer_printf(&b, ",\"message\":\"Operation unavailable or rejected\"}}");
  }
  return b.failed ? -1 : (int)b.used;
}
int ipc_recv(int fd, char *s, size_t cap) {
  struct iovec io = {.iov_base = s, .iov_len = cap - 1};
  struct msghdr h = {.msg_iov = &io, .msg_iovlen = 1};
  ssize_t n = recvmsg(fd, &h, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
  if (n < 0)
    return errno == EAGAIN || errno == EINTR ? -2 : -1;
  if (!n || n > MGMT_IPC_MAX || (h.msg_flags & (MSG_TRUNC | MSG_CTRUNC)))
    return -1;
  s[n] = 0;
  return (int)n;
}
int reply_send(int fd, const char *id, unsigned status, const char *code,
               const char *result) {
  char out[MGMT_IPC_MAX + 1];
  int n = ipc_response(out, sizeof(out), id, status, code, result);
  if (n < 0)
    return -1;
  return send(fd, out, (size_t)n, MSG_DONTWAIT | MSG_NOSIGNAL) == n ? 0 : -1;
}
int ipc_rpc(enum role role, const char *op, const char *payload, char *reply,
            size_t cap, unsigned deadline) {
  int fd = ipc_connect(role);
  if (fd < 0)
    return -1;
  char out[MGMT_IPC_MAX + 1];
  int n = ipc_request(out, sizeof(out), "local", op, payload);
  if (n < 0 || send(fd, out, (size_t)n, MSG_DONTWAIT | MSG_NOSIGNAL) != n) {
    explicit_bzero(out, sizeof(out));
    close_fd(&fd);
    return -1;
  }
  explicit_bzero(out, sizeof(out));
  struct pollfd p = {.fd = fd, .events = POLLIN};
  int ret = poll(&p, 1, (int)deadline);
  if (ret > 0)
    ret = ipc_recv(fd, reply, cap);
  else
    ret = -1;
  close_fd(&fd);
  return ret;
}
int peer_accept(int listener, struct ipc_client *c, unsigned seconds) {
  static uint64_t generation;
  int fd = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
  if (fd < 0)
    return -1;
  enum role r = identify_peer(fd);
  if (r == UNAUTHORIZED) {
    close_fd(&fd);
    return -1;
  }
  struct ucred cred;
  socklen_t n = sizeof(cred);
  if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &n)) {
    close_fd(&fd);
    return -1;
  }
  int bytes = MGMT_IPC_MAX * 2;
  setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bytes, sizeof(bytes));
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bytes, sizeof(bytes));
  *c = (struct ipc_client){.fd = fd,
                           .role = r,
                           .uid = cred.uid,
                           .pid = cred.pid,
                           .deadline = boottime_ms() + seconds * 1000u,
                           .generation = ++generation};
  return fd;
}
void activity(unsigned busy, unsigned sessions, pid_t worker) {
  static uint64_t sequence;
  int fd = ipc_connect(SUPERVISOR);
  if (fd < 0)
    return;
  char payload[160], out[512];
  snprintf(payload, sizeof(payload),
           "{\"busy\":%u,\"sessions\":%u,\"worker\":%ld,\"sequence\":%llu}",
           busy, sessions, (long)worker, (unsigned long long)++sequence);
  int n = ipc_request(out, sizeof(out), "state", "service.state", payload);
  if (n > 0)
    (void)send(fd, out, (size_t)n, MSG_DONTWAIT | MSG_NOSIGNAL);
  close_fd(&fd);
}
int epoll_add(int ep, int fd, uint32_t tag, uint32_t flags) {
  struct epoll_event e = {.events = flags, .data.u32 = tag};
  return epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e);
}
int epoll_mod(int ep, int fd, uint32_t tag, uint32_t flags) {
  struct epoll_event e = {.events = flags, .data.u32 = tag};
  return epoll_ctl(ep, EPOLL_CTL_MOD, fd, &e);
}
int signal_fd(void) {
  sigset_t m;
  sigemptyset(&m);
  sigaddset(&m, SIGTERM);
  sigaddset(&m, SIGINT);
  sigaddset(&m, SIGCHLD);
  sigaddset(&m, SIGUSR1);
  if (sigprocmask(SIG_BLOCK, &m, NULL))
    return -1;
  return signalfd(-1, &m, SFD_CLOEXEC | SFD_NONBLOCK);
}
int timer_fd(unsigned ms) {
  int fd = timerfd_create(CLOCK_BOOTTIME, TFD_CLOEXEC | TFD_NONBLOCK);
  if (fd < 0)
    return -1;
  struct itimerspec t = {
      .it_value = {ms / 1000, (long)(ms % 1000) * 1000000},
      .it_interval = {ms / 1000, (long)(ms % 1000) * 1000000}};
  if (timerfd_settime(fd, 0, &t, NULL)) {
    close_fd(&fd);
    return -1;
  }
  return fd;
}
int timer_arm(int fd, uint64_t ms) {
  struct itimerspec t = {0};
  if (ms != UINT64_MAX) {
    if (ms <= boottime_ms())
      ms = boottime_ms() + 1;
    t.it_value.tv_sec = (time_t)(ms / 1000);
    t.it_value.tv_nsec = (long)(ms % 1000) * 1000000;
  }
  return timerfd_settime(fd, TFD_TIMER_ABSTIME, &t, NULL);
}
int drop_identity(enum role r) {
  pid_t parent = getppid();
  struct rlimit core = {0, 0}, files = {128, 128};
  if (setrlimit(RLIMIT_CORE, &core) || setrlimit(RLIMIT_NOFILE, &files))
    return -1;
  if (!mgmt_test && r != SUPERVISOR) {
    if (setgroups(0, NULL) || setgid(2100) || setuid(role_uid(r)))
      return -1;
    struct __user_cap_header_struct h = {.version =
                                             _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct c[2] = {{0}, {0}};
    if (syscall(SYS_capset, &h, c))
      return -1;
  }
  if (!mgmt_test && r == SUPERVISOR) {
    /* Root keeps ordinary owner access after dropping DAC override. Join the
     * management socket group before limiting capabilities so cross-UID auth
     * and configuration RPCs retain their intended 0660 access. */
    if (setgroups(0, NULL) || setgid(2100))
      return -1;
    struct __user_cap_header_struct h = {.version =
                                             _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct c[2] = {{0}, {0}};
    const unsigned keep[] = {CAP_CHOWN, CAP_KILL, CAP_SETUID, CAP_SETGID,
                             CAP_NET_RAW, CAP_NET_ADMIN, CAP_NET_BIND_SERVICE};
    for (unsigned i = 0; i < sizeof(keep) / sizeof(keep[0]); i++) {
      c[keep[i] / 32].permitted |= 1u << (keep[i] % 32);
      c[keep[i] / 32].effective |= 1u << (keep[i] % 32);
    }
    if (syscall(SYS_capset, &h, c))
      return -1;
  }
  if (r != SUPERVISOR &&
      (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent))
    return -1;
  return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
}
static int directory(const char *fixed, mode_t mode, uid_t uid, gid_t gid) {
  char path[768];
  path_name(path, sizeof(path), fixed);
  if (mkdir(path, mode) && errno != EEXIST)
    return -1;
  int fd = open(path, O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  struct stat st;
  if (fd < 0 || fstat(fd, &st) || !S_ISDIR(st.st_mode) ||
      (st.st_uid != (mgmt_test ? geteuid() : 0) && st.st_uid != uid) ||
      (st.st_mode & 0022)) {
    close_fd(&fd);
    return -1;
  }
  if (!mgmt_test && (((st.st_uid!=uid||st.st_gid!=gid)&&fchown(fd, uid, gid)) || ((st.st_mode&07777)!=mode&&fchmod(fd, mode)))) {
    close_fd(&fd);
    return -1;
  }
  close_fd(&fd);
  return 0;
}
bool persistent_configuration(void) {
  int fd = fixed_open("/etc/persistent-config-required", O_RDONLY, 0);
  if (fd < 0) return false;
  struct stat st;
  bool enabled = !fstat(fd, &st) && S_ISREG(st.st_mode);
  close_fd(&fd);
  return enabled;
}

static int persistent_credentials(void) {
  if (mgmt_test || !persistent_configuration())
    return 0;
  int data = fixed_open("/data", O_RDONLY | O_DIRECTORY, 0);
  struct statfs fs;
  if (data < 0 || fstatfs(data, &fs) || (unsigned long)fs.f_type != 0x24051905) {
    close_fd(&data);
    return -1;
  }
  if (directory("/data/credentials", 0700, role_uid(AUTH), 2100) || fsync(data)) {
    close_fd(&data);
    return -1;
  }
  close_fd(&data);
  int durable = fixed_open("/data/credentials", O_RDONLY | O_DIRECTORY, 0);
  int working = fixed_open(RUNTIME "/credentials", O_RDONLY | O_DIRECTORY, 0);
  struct stat source, destination;
  if (durable < 0 || working < 0 || fstat(durable, &source) || fstat(working, &destination)) {
    close_fd(&durable); close_fd(&working); return -1;
  }
  bool bound = source.st_dev == destination.st_dev && source.st_ino == destination.st_ino;
  close_fd(&durable); close_fd(&working);
  if (!bound && mount("/data/credentials", RUNTIME "/credentials", NULL, MS_BIND, NULL))
    return -1;
  return 0;
}

int prepare_runtime(void) {
  if (ipc_selftest())
    return -1;
  if (directory(RUNTIME, 0755, 0, 2100))
    return -1;
  for (unsigned r = 0; r < ROLES; r++) {
    char fixed[96];
    snprintf(fixed, sizeof(fixed), RUNTIME "/%s", role_names[r]);
    if (directory(fixed, 0750, role_uid((enum role)r), 2100))
      return -1;
  }
  if (directory(RUNTIME "/credentials", 0700, role_uid(AUTH), 2100)) {
    /* Existing private directories are checked for their dedicated owner. */
    int fd = fixed_open(RUNTIME "/credentials", O_RDONLY | O_DIRECTORY, 0);
    struct stat s;
    if (fd < 0 || fstat(fd, &s) || s.st_uid != role_uid(AUTH) ||
        (s.st_mode & 0077)) {
      close_fd(&fd);
      return -1;
    }
    close_fd(&fd);
  }
  return persistent_credentials();
}
void safe_log(const char *service, const char *operation, unsigned status,
              uint64_t duration) {
  safe_log_request(service, "-", operation, status, duration);
}
void safe_log_request(const char *service, const char *id,
                      const char *operation, unsigned status,
                      uint64_t duration) {
  static uint64_t window;
  static unsigned count;
  uint64_t now = boottime_ms();
  if (now - window >= 10000) {
    window = now;
    count = 0;
  }
  if (count++ >= 20)
    return;
  char record[512];
  int length = snprintf(record, sizeof(record),
          "{\"boottime_ms\":%llu,\"service\":\"%s\",\"request_id\":\"%.48s\","
          "\"op\":\"%s\",\"status\":%u,\"duration_ms\":%llu}\n",
          (unsigned long long)now, service, id, operation, status,
          (unsigned long long)duration);
  if (length > 0 && (size_t)length < sizeof(record)) {
    fputs(record, stderr);
    if (!mgmt_test)
      syslog(LOG_DAEMON | (status >= 400 ? LOG_WARNING : LOG_INFO), "%s", record);
  }
}

/* RAM trials retain their existing lifecycle. NAND images require durable
 * confirmation and fail closed when the configuration volume is unavailable.
 */
int persist_confirmed_settings(void)
{
  if (!persistent_configuration())
    return 0;
  const char *root=mgmt_test ? mgmt_prefix : "/";
  int rc=config_store_save(root);
  if (!rc && config_store_end(root)) return -2;
  return rc;
}

unsigned confirmation_seconds(void) {
  char data[8], extra;
  unsigned seconds=0;
  int fd=fixed_open(CONFIRM_POLICY,O_RDONLY|O_NONBLOCK,0);
  if(fd<0)return MGMT_CONFIRM_SECONDS;
  struct stat st;
  bool valid=!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_size>0&&st.st_size<=4 &&
             read(fd,data,sizeof(data))==st.st_size;
  close_fd(&fd);
  if(!valid)return MGMT_CONFIRM_SECONDS;
  size_t length=(size_t)st.st_size;
  if(data[length-1]=='\n')length--;
  data[length]=0;
  if(!length||length>3||strspn(data,"0123456789")!=length||
     (length>1&&data[0]=='0')||sscanf(data,"%u%c",&seconds,&extra)!=1)
    return MGMT_CONFIRM_SECONDS;
  return !seconds || (seconds>=MGMT_CONFIRM_MIN && seconds<=MGMT_CONFIRM_MAX)
             ? seconds : MGMT_CONFIRM_SECONDS;
}
int commit_confirmed_settings(const char *marker, const char *id) {
  if (!persistent_configuration()) return 0;
  if (strcmp(marker,"settings-commit-id") && strcmp(marker,"wifi-commit-id")) return -1;
  int directory = fixed_open(RUNTIME "/mgmtd", O_RDONLY | O_DIRECTORY, 0);
  if (directory < 0) return -1;
  int result = atomic_write(directory,marker,id,strlen(id),0600);
  char mode[1024];
  int length = read_small("/proc/fc/ctrl/hwnat",mode,sizeof(mode));
  if (!result && length > 2 && mode[0] >= '0' && mode[0] <= '5' && mode[1] == ':') {
    char saved[] = {mode[0], '\n'};
    result = atomic_write(directory,"confirmed-offload-mode",saved,sizeof(saved),0600);
  } else if (!result && length < 0 && errno != ENOENT) result = -1;
  close_fd(&directory);
  return result ? -1 : persist_confirmed_settings();
}
int confirmed_settings_match(const char *marker, const char *id) {
  if (!persistent_configuration()) return 1;
  if (strcmp(marker,"settings-commit-id") && strcmp(marker,"wifi-commit-id")) return -1;
  char relative[128];
  snprintf(relative,sizeof(relative),"run/router-mgmt/mgmtd/%s",marker);
  return config_store_matches(mgmt_test ? mgmt_prefix : "/",relative,id);
}
