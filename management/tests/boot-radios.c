/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Run the actual startup coordinator against two fake radio adapters. */
#include "../settings.c"
#include <assert.h>

static int overlap, fail, applied;
static int mock_read(const char *name, char *out, size_t capacity) {
  (void)name; (void)out; (void)capacity;
  return 0;
}
static int mock_prepare(const struct json *j, int params, const char *name,
                        const char *dir) {
  (void)j; (void)params;
  int second = !strcmp(name, "r5");
  if (settings_put(dir, "prepared", name, strlen(name), 0600)) return -1;
  if (overlap) {
    char other[16];
    unsigned n;
    for (n = 0; n < 200; n++) {
      if (settings_get(second ? RUNTIME "/mgmtd/boot-5" : RUNTIME "/mgmtd/boot-6",
                       "prepared", other, sizeof(other)) > 0) break;
      usleep(10000);
    }
    assert(n < 200);
  }
  return fail == (second ? 2 : 1) ? -1 : 0;
}
static int mock_apply(const char *name, const char *dir, bool rollback) {
  char prepared[16];
  assert(!rollback && settings_get(dir, "prepared", prepared, sizeof(prepared)) > 0);
  assert(!strcmp(prepared, name));
  assert(!strcmp(name, applied == 0 ? "r24" : "r5"));
  applied++;
  return fail == 3 && applied == 2 ? -1 : 0;
}
int main(int argc, char **argv) {
  assert(argc == 3);
  mgmt_test = true;
  mgmt_boot_restore = true;
  assert(strlen(argv[1]) < sizeof(mgmt_prefix));
  strcpy(mgmt_prefix, argv[1]);
  fail = atoi(argv[2]);
  overlap = fail != 4;
  struct settings_adapter radio = {
    .component="radio", .read=mock_read, .prepare=mock_prepare, .apply=mock_apply
  };
  assert(!settings_register_adapters(&radio, 1));
  assert(!settings_put(RUNTIME "/mgmtd", "restore-radio-r24.json", "{}", 2, 0600));
  if (overlap)
    assert(!settings_put(RUNTIME "/mgmtd", "restore-radio-r5.json", "{}", 2, 0600));
  int rc = prepare_radios(BOOT_RADIO_FIRST);
  assert(applied == 0);
  if (!rc) rc = apply_radios(BOOT_RADIO_FIRST);
  assert((rc == 0) == (fail == 0 || fail == 4));
  assert(applied == (fail == 1 || fail == 2 ? 0 : fail == 4 ? 1 : 2));
  assert(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);
  return 0;
}
