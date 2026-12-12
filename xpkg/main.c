/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "rpk.h"
#include "firmware.h"
#include "services.h"
#include "sync.h"
#include "transaction.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>
int rpk_run_service(const char *, char *, unsigned);
static void usage(void) {
  puts("XPKG package manager\n  xpkg -S[e] [--preview] PACKAGE...\n  "
       "xpkg -Syu | -Sy | -Ss [SEARCH]\n  xpkg catalog [OFFSET]\n  xpkg -U [--ephemeral] [--preview] "
       "FILE...\n  xpkg -Q | -Qi NAME | -Qo PATH | -Qk NAME\n  xpkg -Rns "
       "[--preview] NAME...\n  xpkg rollback\n  xpkg repo HTTP_URL\n  xpkg trust update AUTHORIZATION SIGNATURE\n  xpkg "
       "firmware status | firmware download BASEURL | firmware install STAGEDDIR [--reboot]\nInstalled packages and trust state persist when "
       "persistent storage is configured; RAM trials remain ephemeral.");
}
int main(int argc, char **argv) {
  char error[512] = "";
  int rc = -1;
  if (argc < 2 || !strcmp(argv[1], "--help")) {
    usage();
    return argc < 2 ? 2 : 0;
  }
  if (!strcmp(argv[1], "--check-archive") && argc == 3) {
    struct rpk_archive_summary s;
    rc = rpk_check_archive(argv[2], &s, error, sizeof error);
    if (!rc)
      printf("Container structure valid: %u entries (authentication required "
             "for installation)\n",
             s.files);
  } else if (!strcmp(argv[1], "--prepare-ram") && argc == 2)
    rc = rpk_prepare_ram(error, sizeof error);
  else if (!strcmp(argv[1], "boot-services") && argc == 2)
    rc = rpk_boot_services(error, sizeof error);
  else if (!strcmp(argv[1], "--service-exec") && argc == 3)
    rc = rpk_run_service(argv[2], error, sizeof error);
  else if (!strcmp(argv[1], "firmware") && argc == 3 &&
           !strcmp(argv[2], "status")) {
    rc = rpk_firmware_status(error, sizeof error);
  } else if (!strcmp(argv[1], "firmware") && argc == 4 && !strcmp(argv[2], "download")) {
    rc = rpk_firmware_download(argv[3], error, sizeof error);
  } else if (!strcmp(argv[1], "firmware") && (argc == 4 || (argc == 5 && !strcmp(argv[4], "--reboot"))) && !strcmp(argv[2], "install")) {
    rc = rpk_firmware_install(argv[3], argc == 5, error, sizeof error);
  } else if (!strcmp(argv[1], "trust") && argc == 5 &&
             !strcmp(argv[2], "update")) {
    rc = rpk_trust_update(argv[3], argv[4], error, sizeof error);
  } else if (!strcmp(argv[1], "repo") && argc == 3) {
    if (geteuid() || rpk_prepare_ram(error, sizeof error))
      rc = -1;
    else {
      FILE *f = fopen("/run/rpk/repository.conf", "we");
      if (f) {
        rc = fprintf(f, "%s\n", argv[2]) < 0 ? -1 : 0;
        if (fclose(f))
          rc = -1;
      }
    }
  } else if (!strcmp(argv[1],"catalog") && (argc==2 || argc==3)) {
    const char *start = argc==2 ? "0" : argv[2];
    if (*start && strlen(start)<=3 && strspn(start,"0123456789")==strlen(start))
      rc = rpk_catalog((unsigned)strtoul(start,NULL,10), error, sizeof error);
  } else if (!strncmp(argv[1], "-Q", 2))
    rc = rpk_query(argc - 1, argv + 1, error, sizeof error);
  else if (!strcmp(argv[1], "rollback") && argc == 2)
    rc = rpk_transaction_rollback(error, sizeof error);
  else if (!strcmp(argv[1], "-U") || !strcmp(argv[1], "-S") ||
           !strcmp(argv[1], "-Se") || !strcmp(argv[1], "-Rns") ||
           !strcmp(argv[1], "-Syu") || !strcmp(argv[1], "-Sy") ||
           !strcmp(argv[1], "-Ss")) {
    const char *args[64];
    unsigned count = 0;
    int preview = 0;
    for (int i = 2; i < argc; i++) {
      if (!strcmp(argv[i], "--preview"))
        preview = 1;
      else if (!strcmp(argv[i], "--ephemeral"))
        continue;
      else if (argv[i][0] == '-' || count == 64) {
        snprintf(error, sizeof error, "invalid option or argument limit");
        goto done;
      } else
        args[count++] = argv[i];
    }
    if (!strcmp(argv[1], "-U"))
      rc = rpk_transaction_install(args, count, preview, error, sizeof error);
    else if (!strcmp(argv[1], "-Rns"))
      rc = rpk_transaction_remove(args, count, 1, preview, error, sizeof error);
    else {
      int action = RPK_SYNC_INSTALL;
      if (!strcmp(argv[1], "-Syu"))
        action = RPK_SYNC_UPGRADE;
      else if (!strcmp(argv[1], "-Sy"))
        action = RPK_SYNC_REFRESH;
      else if (!strcmp(argv[1], "-Ss"))
        action = RPK_SYNC_SEARCH;
      rc = rpk_sync(action, args, count, preview, error, sizeof error);
    }
  } else
    snprintf(error, sizeof error, "unknown command; use --help");
done:
  if (rc)
    fprintf(stderr, "xpkg: %s\n", *error ? error : "operation failed");
  return rc ? 1 : 0;
}
