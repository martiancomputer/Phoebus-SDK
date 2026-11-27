/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
#ifdef MGMT_TEST
  const char *root = getenv("MGMT_TEST_ROOT"),
             *executable = getenv("MGMT_TEST_EXECUTABLE"),
             *worker = getenv("MGMT_TEST_WORKER");
  if (!root || strncmp(root, "/tmp/", 5) ||
      strlen(root) >= sizeof(mgmt_prefix) || !executable ||
      strlen(executable) >= sizeof(mgmt_executable) || !worker ||
      strlen(worker) >= sizeof(worker_executable))
    return 2;
  mgmt_test = true;
  snprintf(mgmt_prefix, sizeof(mgmt_prefix), "%s", root);
  snprintf(mgmt_executable, sizeof(mgmt_executable), "%s", executable);
  snprintf(worker_executable, sizeof(worker_executable), "%s", worker);
#else
  if (geteuid() != 0) {
    fprintf(
        stderr,
        "Management control requires the protected service or root console\n");
    return 1;
  }
#endif
  const char *name = strrchr(argv[0], '/');
  name = name ? name + 1 : argv[0];
  if (!strcmp(name, "management-runtime") && argc > 1) {
    name = argv[1];
    argc--;
    argv++;
  }
  if (!strcmp(name, "mgmtctl")) {
    prctl(PR_SET_NAME, "mgmtctl");
    return ctl_main(argc, argv);
  }
  if (!strcmp(name, "mgmt-bench")) {
    prctl(PR_SET_NAME, "mgmt-bench");
    return bench_main(argc, argv);
  }
  for (unsigned r = 0; r < ROLES; r++)
    if (!strcmp(name, role_names[r])) {
      prctl(PR_SET_NAME, role_names[r]);
      if (r == SUPERVISOR && argc == 2 && !strcmp(argv[1], "--boot-check"))
        return prepare_runtime() ? 1 : 0;
      if (r == SUPERVISOR && argc == 2 && !strcmp(argv[1], "--notify-fd=3")) {
        struct stat s;
        if (fstat(3, &s) || !S_ISFIFO(s.st_mode))
          return 1;
        mgmt_notify_fd = 3;
        return mgmtd_main();
      }
      if (r == SUPERVISOR && argc == 1)
        return mgmtd_main();
      if (r == WEB && argc == 2)
        return webd_main(3, argv[1]);
      if (argc != 1)
        return 2;
      if (r == AUTH)
        return authd_main();
      if (r == STATS)
        return statsd_main();
      if (r == CONFIG)
        return configd_main();
    }
  fprintf(stderr,
          "Use a fixed management service name, mgmtctl, or mgmt-bench\n");
  return 2;
}
