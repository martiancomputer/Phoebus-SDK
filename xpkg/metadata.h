/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_METADATA_H
#define RPK_METADATA_H
#include <stddef.h>
#include <stdint.h>
#define RPK_MAX_RELATIONS 32
#define RPK_RELATION_LEN 128
#define RPK_MAX_BACKUPS 32
#define RPK_BACKUP_PATH_LEN 256
struct rpk_package {
  char name[64], version[64], pkgid[65], description[256];
  char arch[32], isa[32], endian[16], float_abi[32], libc[64], loader[128];
  char os_abi_min[64], os_abi_max[64], kernel[128], module_abi[128];
  uint64_t installed_bytes;
  unsigned file_count;
  unsigned depends_count, provides_count, conflicts_count, groups_count;
  char depends[RPK_MAX_RELATIONS][RPK_RELATION_LEN];
  char provides[RPK_MAX_RELATIONS][RPK_RELATION_LEN];
  char conflicts[RPK_MAX_RELATIONS][RPK_RELATION_LEN];
  char groups[RPK_MAX_RELATIONS][RPK_RELATION_LEN];
  unsigned backup_count;
  char backup[RPK_MAX_BACKUPS][RPK_BACKUP_PATH_LEN];
};
int rpk_pkginfo_parse(const char *, size_t, struct rpk_package *, char *,
                      unsigned);
/* Canonical MTREE: RPK-MTREE-1 LF then sha256hex SP size SP relative-path LF.
 * Every regular file and symlink must be listed once; metadata files excluded.
 * Symlinks hash literal target bytes and use target length as size. Targets
 * must be relative and resolve lexically within the package. */
int rpk_mtree_verify(const char *root, const char *, size_t, char *, unsigned);
int rpk_sha256_file_limit(const char *, uint64_t, char hex[65], uint64_t *, char *, unsigned);
int rpk_sha256_file(const char *, char hex[65], uint64_t *, char *, unsigned);
#endif
