/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Exercise bounded terminal transport using local socket pairs, never a shell.
 */
#include "../terminal.c"
#include "../platform.h"
#include <assert.h>
static struct json parsed(const char *text) {
  struct json json;
  assert(!json_parse(&json, text, strlen(text)));
  return json;
}
static void mkdir_fixture(const char *path) {
  char full[768];
  path_name(full, sizeof(full), path);
  assert(!mkdir(full, 0700));
}
int main(void) {
  mgmt_test = true;
  char root[] = "/tmp/mgmt-terminal-XXXXXX";
  assert(mkdtemp(root));
  strcpy(mgmt_prefix, root);
  mkdir_fixture("/run");
  mkdir_fixture(RUNTIME);
  mkdir_fixture(RUNTIME "/mgmtd");
  mkdir_fixture(RUNTIME "/mgmtd/administration");
  assert(!platform_write(RUNTIME "/mgmtd/administration/terminal.json",
                         "{\"enabled\":true}", 16, 0600));
  assert(terminal_enabled());
  char session[65], another[65], output[8192];
  memset(session, 'a', 64);
  session[64] = 0;
  memset(another, 'b', 64);
  another[64] = 0;
  uint64_t expiry_time = boottime_ms() + 900000;
  struct json json = parsed("{}");
  assert(terminal_operation("terminal.open", &json, 0, session, expiry_time,
                            output, sizeof(output)) < 0);
  int pair[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0,
                     pair));
  master = pair[0];
  strcpy(owner, session);
  expiry = expiry_time;
  json = parsed("{\"data\":\"ZWNobyBvawo=\"}");
  assert(terminal_operation("terminal.write", &json, 0, another, expiry_time,
                            output, sizeof(output)) < 0);
  assert(terminal_operation("terminal.write", &json, 0, session, expiry_time,
                            output, sizeof(output)) > 0);
  char received[32];
  assert(read(pair[1], received, sizeof(received)) == 8);
  assert(!memcmp(received, "echo ok\n", 8));
  json = parsed("{\"data\":\"A===\"}");
  assert(terminal_operation("terminal.write", &json, 0, session, expiry_time,
                            output, sizeof(output)) < 0);
  assert(write(pair[1], "hello\n", 6) == 6);
  json = parsed("{}");
  assert(terminal_operation("terminal.read", &json, 0, session, expiry_time,
                            output, sizeof(output)) > 0);
  assert(strstr(output, "aGVsbG8K"));
  assert(strstr(output, "\"uid\":2104"));
  assert(!queued_size);
  char excessive[5120];
  memset(excessive, 'x', sizeof(excessive));
  assert(write(pair[1], excessive, sizeof(excessive)) == sizeof(excessive));
  terminal_ready();
  assert(queued_size == 4096);
  terminal_ready();
  assert(master == -1 && overflow);
  close(pair[1]);
  terminal_shutdown();
  puts(root);
  return 0;
}
