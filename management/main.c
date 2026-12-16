/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "common.h"
#include "config-store.h"
#include "settings.h"
#include "administration.h"
#include "wireless.h"
#include "network.h"
#include "policy.h"
#include <stdio.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ssh-composite.h"
/* The service supervisor creates the marker only after policy replay.
 * Subscribe before checking existence to avoid losing the creation event. */
static int wait_config(void) {
  int fd = inotify_init1(IN_CLOEXEC);
  if (fd < 0) return -1;
  if (inotify_add_watch(fd, "/run", IN_CREATE | IN_MOVED_TO) < 0) goto fail;
  for (;;) {
    /* The directory can be created or replaced after the supervisor
     * starts. Watch the parent before installing the more specific watch. */
    if (inotify_add_watch(fd, RUNTIME, IN_CREATE | IN_MOVED_TO |
                          IN_MOVE_SELF | IN_DELETE_SELF) < 0 && errno != ENOENT)
      goto fail;
    if (!access(RUNTIME "/config-restored", F_OK)) {
      close(fd);
      return 0;
    }
    if (errno != ENOENT) goto fail;
    char events[4096];
    ssize_t n;
    do { n = read(fd, events, sizeof(events)); } while (n < 0 && errno == EINTR);
    if (n <= 0) goto fail;
  }
fail:
  close(fd);
  return -1;
}

int main(int argc, char **argv) {
  if (argc==2 && !strcmp(argv[1],"--verify-composite")) return composite_verify();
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
  if (!strcmp(name, "config-store") && argc == 3 && !strcmp(argv[1], "--wan-bound"))
    return policy_wan_bound(argv[2]) ? 1 : 0;
  if (!strcmp(name, "config-store") && argc == 2 && !strcmp(argv[1], "--sqm-reconcile"))
    return network_sqm_reconcile() ? 1 : 0;
  if (!strcmp(name, "config-store") && argc == 2 && !strcmp(argv[1], "--forwarding-ready"))
    return network_forwarding_ready() ? 1 : 0;
  if (!strcmp(name, "config-store") && argc == 2 && !strcmp(argv[1], "--start-uplink"))
    return network_start_confirmed() ? 1 : 0;
  if (!strcmp(name, "config-store") && argc == 3 && !strcmp(argv[1], "--bss-enabled")) {
    int enabled = wireless_service_enabled(argv[2]);
    return enabled > 0 ? 0 : enabled == 0 ? 1 : 2;
  }
  if (!strcmp(name, "config-store") && argc == 3 && !strcmp(argv[1], "--radio-power")) {
    if (strcmp(argv[2], "r24") && strcmp(argv[2], "r5")) return 2;
    int power = wireless_saved_power(argv[2]);
    if (power < 0) return 1;
    printf("%d\n", power);
    return 0;
  }
  if (!strcmp(name, "config-store") && argc == 2 && !strcmp(argv[1], "--wan-dhcp")) {
    int dhcp = network_wan_uses_dhcp();
    return dhcp > 0 ? 0 : dhcp == 0 ? 1 : 2;
  }
  if (!strcmp(name, "config-store") && argc == 2 && !strcmp(argv[1], "--start-services"))
    return wireless_start_confirmed() || network_start_confirmed() ? 1 : 0;
  if (!strcmp(name, "config-store") && argc == 3 &&
      !strcmp(argv[1], "--service-enabled")) {
    if (strcmp(argv[2], "ntpd") && strcmp(argv[2], "gpio-daemon") &&
        strcmp(argv[2], "kmsg-relay")) return 2;
    char path[192], content[512];
    snprintf(path, sizeof(path), RUNTIME "/mgmtd/administration/service-%s.json", argv[2]);
    int length = settings_read_file(path, content, sizeof(content));
    if (length < 0) {
      if (errno != ENOENT) return 2;
      if (!strcmp(argv[2], "ntpd") &&
          settings_read_file("/etc/ntp-management.conf", content, sizeof(content)) > 0)
        return content[0] == '0' ? 1 : 0;
      return 0;
    }
    struct json json;
    bool enabled;
    if (json_parse(&json, content, (size_t)length) ||
        settings_boolean(&json, 0, "enabled", &enabled)) return 2;
    return enabled ? 0 : 1;
  }
  if (!strcmp(name, "config-store") && argc == 2) {
    const char *root = mgmt_test ? mgmt_prefix : "/";
    if (!strcmp(argv[1], "--restore"))
      return config_store_restore(root) ? 1 : 0;
    if (!strcmp(argv[1], "--save"))
      return config_store_save(root) ? 1 : 0;
    return 2;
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
      if (r == SUPERVISOR && argc == 2 && !strcmp(argv[1], "--network-ready")) {
        extern int tailscale_boot_network_ready(void);
        if (ipsec_boot_start()) safe_log("boot","ipsec-start",500,0);
        return tailscale_boot_network_ready() ? 1 : 0;
      }
      if (r == SUPERVISOR && argc == 2 && !strcmp(argv[1], "--restore-uplink"))
        return settings_boot_restore_uplink() ? 1 : 0;
      if (r == SUPERVISOR && argc == 2 && !strcmp(argv[1], "--prepare-radios"))
        return settings_boot_prepare_radios() ? 1 : 0;
      if (r == SUPERVISOR && (argc == 2 || (argc == 3 && !strcmp(argv[2], "--radios-prepared"))) &&
          !strcmp(argv[1], "--restore-config"))
        return settings_boot_restore(argc == 3) ? 1 : 0;
      if (r == SUPERVISOR && argc == 2 && !strcmp(argv[1], "--wait-config"))
        return wait_config() ? 1 : 0;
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
