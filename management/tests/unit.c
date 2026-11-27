/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "../common.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static uint64_t fake_now;
static uint64_t fake_time(void) { return fake_now; }
#define boottime_ms fake_time
#include "../auth.c"
#undef boottime_ms

static int random_zero, write_mode, write_calls, sync_fail, sync_calls,
    rename_fail, close_fail, reused = -1, closed_calls;
ssize_t __real_write(int, const void *, size_t);
int __real_close(int);
int __real_fsync(int);
int __real_renameat(int, const char *, int, const char *);
ssize_t __real_getrandom(void *, size_t, unsigned);
ssize_t __wrap_getrandom(void *out, size_t n, unsigned flags) {
  if (random_zero) {
    memset(out, 0, n);
    return (ssize_t)n;
  }
  return __real_getrandom(out, n, flags);
}
ssize_t __wrap_write(int fd, const void *data, size_t n) {
  if (write_mode) {
    write_calls++;
    if (write_calls == 1 && n > 1)
      return __real_write(fd, data, n / 2);
    if (write_calls == 2) {
      errno = write_mode == 1 ? EINTR : ENOSPC;
      return -1;
    }
  }
  return __real_write(fd, data, n);
}
int __wrap_fsync(int fd) {
  if (sync_fail && ++sync_calls == sync_fail) {
    errno = EIO;
    return -1;
  }
  return __real_fsync(fd);
}
int __wrap_renameat(int a, const char *b, int c, const char *d) {
  if (rename_fail) {
    errno = EIO;
    return -1;
  }
  return __real_renameat(a, b, c, d);
}
int __wrap_close(int fd) {
  if (close_fail) {
    close_fail = 0;
    closed_calls++;
    int result = __real_close(fd);
    assert(!result);
    reused = open("/dev/null", O_RDONLY | O_CLOEXEC);
    assert(reused == fd);
    errno = EINTR;
    return -1;
  }
  return __real_close(fd);
}
static void value(int dir, const char *expected) {
  int fd = openat(dir, "credentials", O_RDONLY | O_CLOEXEC);
  assert(fd >= 0);
  char data[64] = {0};
  ssize_t n = read(fd, data, sizeof(data) - 1);
  assert(n == (ssize_t)strlen(expected) && !strcmp(data, expected));
  assert(!close(fd));
}
static void reset_faults(void) {
  write_mode = write_calls = sync_fail = sync_calls = rename_fail = close_fail =
      closed_calls = 0;
}
static void atomic_tests(void) {
  char name[] = "/tmp/management-unit-XXXXXX";
  assert(mkdtemp(name));
  int dir = open(name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  assert(dir >= 0);
  assert(!atomic_write(dir, "credentials", "old", 3, 0600));
  int existing =
      openat(dir, ".new-0000000000000000", O_WRONLY | O_CREAT | O_EXCL, 0600);
  assert(existing >= 0);
  assert(__real_write(existing, "keep", 4) == 4);
  assert(!__real_close(existing));
  random_zero = 1;
  assert(atomic_write(dir, "credentials", "ignored", 7, 0600) == -1);
  random_zero = 0;
  assert(faccessat(dir, ".new-0000000000000000", F_OK, 0) == 0);
  assert(!unlinkat(dir, ".new-0000000000000000", 0));
  write_mode = 1;
  assert(!atomic_write(dir, "credentials", "new-value", 9, 0600));
  reset_faults();
  value(dir, "new-value");
  write_mode = 2;
  assert(atomic_write(dir, "credentials", "broken-write", 12, 0600) == -1);
  reset_faults();
  value(dir, "new-value");
  sync_fail = 1;
  assert(atomic_write(dir, "credentials", "broken-sync", 11, 0600) == -1);
  reset_faults();
  value(dir, "new-value");
  rename_fail = 1;
  assert(atomic_write(dir, "credentials", "broken-rename", 13, 0600) == -1);
  reset_faults();
  value(dir, "new-value");
  close_fail = 1;
  assert(atomic_write(dir, "credentials", "broken-close", 12, 0600) == -1);
  assert(closed_calls == 1 && reused >= 0 && fcntl(reused, F_GETFD) >= 0);
  assert(!__real_close(reused));
  reused = -1;
  reset_faults();
  value(dir, "new-value");
  sync_fail = 2;
  assert(atomic_write(dir, "credentials", "uncertain", 9, 0600) == -2);
  reset_faults();
  value(dir, "uncertain");
  struct stat st;
  assert(!fstatat(dir, "credentials", &st, AT_SYMLINK_NOFOLLOW) &&
         (st.st_mode & 0777) == 0600);
  assert(!unlinkat(dir, "credentials", 0));
  assert(!close(dir));
  assert(!rmdir(name));
  puts("PASS: short writes, EINTR, write/fsync/rename failures, exactly-once "
       "close with fd reuse, durability-uncertain result");
}
static void parsing_tests(void) {
  struct json j;
  uint64_t number;
  char out[32];
  const char *bad[] = {"",
                       "{",
                       "[1,]",
                       "{\"a\":1,\"a\":2}",
                       "{\"a\":1,\"\\u0061\":2}",
                       "{\"x\":01}",
                       "{\"x\":-}",
                       "{\"x\":NaN}",
                       "{\"x\":\"\\u0000\"}",
                       "{\"x\":\"\\ud800\"}",
                       "{} trailing"};
  for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
    assert(json_parse(&j, bad[i], strlen(bad[i])) < 0);
  const char *unicode = "{\"x\":\"\\ud83d\\ude00\",\"n\":18446744073709551615}";
  assert(!json_parse(&j, unicode, strlen(unicode)));
  assert(json_string(&j, json_get(&j, 0, "x"), out, sizeof(out)) == 4);
  assert(json_string(&j, json_get(&j, 0, "x"), out, 4) == -2);
  assert(!json_uint(&j, json_get(&j, 0, "n"), &number) && number == UINT64_MAX);
  char peer_key[73], peer_map[256];
  memcpy(peer_key, "nodekey:", 8);
  memset(peer_key + 8, '1', 64); peer_key[72] = 0;
  snprintf(peer_map, sizeof(peer_map), "{\"%s\":{\"Online\":true}}", peer_key);
  assert(!json_parse(&j, peer_map, strlen(peer_map)));
  assert(json_get(&j, 0, peer_key) > 0);
  const char *overflow = "{\"n\":18446744073709551616}";
  assert(!json_parse(&j, overflow, strlen(overflow)));
  assert(json_uint(&j, json_get(&j, 0, "n"), &number) < 0);
  char input[4096];
  uint32_t random = 1;
  for (unsigned iteration = 0; iteration < 5000; iteration++) {
    size_t n = iteration % sizeof(input);
    for (size_t i = 0; i < n; i++) {
      random = random * 1664525 + 1013904223;
      input[i] = (char)(random >> 24);
    }
    if (!json_parse(&j, input, n))
      for (int i = 0; i < j.count; i++)
        assert(j.t[i].next > i && j.t[i].next <= j.count);
  }
  char request[1024];
  int n = ipc_request(request, sizeof(request), "test", "session.validate",
                      "{\"token\":\"synthetic\"}");
  struct request r;
  assert(n > 0 && !request_parse(&r, request, (size_t)n));
  assert(MGMT_PSS_KIB == 20480 && MGMT_AUTH_ACTIVE == 1 &&
         MGMT_AUTH_WAITING == 1 && MGMT_SESSION_SECONDS == 900 &&
         MGMT_CONFIRM_SECONDS == 90 && MGMT_IPC_MAX == 16384 &&
         MGMT_KDF_KIB == 19456 && MGMT_KDF_PASSES == 2 && MGMT_KDF_LANES == 1);
  assert(!ipc_selftest());
  puts("PASS: strict/duplicate-key JSON, Unicode bounds, integer overflow, "
       "parser fuzz, IPC self-test, shared limits");
}
static void session_tests(void) {
  struct authentication a = {0};
  unsigned char raw[32] = {1};
  char token[65];
  hex_encode(raw, 32, token);
  SHA256(raw, 32, a.sessions[0].digest);
  a.sessions[0].used = true;
  a.sessions[0].created = 1000;
  a.sessions[0].expires = 1000 + MGMT_SESSION_SECONDS * 1000u;
  fake_now = 1000;
  assert(session_find(&a, token) == 0);
  uint64_t expires = a.sessions[0].expires;
  fake_now = expires - 1;
  assert(session_find(&a, token) == 0 && a.sessions[0].expires == expires);
  a.sessions[0].wall = 2147483640;
  assert(session_find(&a, token) == 0 && a.sessions[0].expires == expires);
  fake_now = expires;
  assert(session_find(&a, token) == -1 && !a.sessions[0].used);
  fake_now = 1000;
  assert(session_find(&a, token) == -1);
  memset(&a, 0, sizeof(a));
  assert(session_find(&a, token) == -1);
  puts("PASS: 900-second exact boundary, no sliding renewal, wall-time "
       "independence, no expired-session resurrection, restart revocation");
}
int main(void) {
  mgmt_test = true;
  parsing_tests();
  session_tests();
  atomic_tests();
  return 0;
}
