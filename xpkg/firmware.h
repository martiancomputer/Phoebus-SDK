/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_FIRMWARE_H
#define RPK_FIRMWARE_H
#include <stddef.h>
#include <stdint.h>
#define RPK_FIRMWARE_MAX_BYTES (64u * 1024u * 1024u)
#define RPK_FIRMWARE_MANIFEST_MAX 4096u
struct rpk_firmware_manifest {
    uint64_t sequence, expires, image_size;
    char board[32], device[65], calibration[65], sha256[65];
    char os_abi[64], libc[64], loader[128], kernel[128], module_abi[65];
};
int rpk_firmware_manifest_parse(const void *, size_t,
                                struct rpk_firmware_manifest *, char *, unsigned);
int rpk_firmware_image_check_fd(int, uint64_t, char *, unsigned);
int rpk_firmware_image_check(const char *, uint64_t, char *, unsigned);
int rpk_firmware_download(const char *, char *, unsigned);
int rpk_firmware_install(const char *, int reboot_after, char *, unsigned);
int rpk_firmware_status(char *, unsigned);
#endif
