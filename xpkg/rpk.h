/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_H
#define RPK_H
#include <stdint.h>
#define RPK_TMPFS_BYTES (24u * 1024u * 1024u)
#define RPK_MAX_ARCHIVE_BYTES RPK_TMPFS_BYTES
#define RPK_MAX_EXPANDED_BYTES RPK_TMPFS_BYTES
#define RPK_MAX_FILES 2048u
#define RPK_MAX_PATH 256u
#define RPK_MAX_METADATA (64u * 1024u)
#define RPK_ZSTD_WINDOW_LOG 20
struct rpk_archive_summary {
    uint64_t expanded_bytes;
    uint64_t payload_bytes;
    unsigned files;
    unsigned metadata;
};
/* Container validation only. This API never authorizes installation. */
int rpk_check_archive(const char *path, struct rpk_archive_summary *summary,
                      char *error, unsigned error_size);
int rpk_extract_archive(const char *, const char *, struct rpk_archive_summary *, char *, unsigned);
int rpk_prepare_ram(char *error, unsigned error_size);
int rpk_prepare_firmware_ram(char *error, unsigned error_size);
#endif
