/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Read-only firmware staging verifier. This program never opens a flash device. */
#define _GNU_SOURCE
#include "firmware.h"
#include "metadata.h"
#include "trust.h"
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int read_regular(const char *path, char *buffer, size_t capacity)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    struct stat st;
    if (fd < 0) return -1;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (unsigned long long)st.st_size >= capacity) { close(fd); return -1; }
    size_t used = 0;
    while (used < (size_t)st.st_size) {
        ssize_t got = read(fd, buffer + used, (size_t)st.st_size - used);
        if (got <= 0) { close(fd); return -1; }
        used += (size_t)got;
    }
    char extra;
    if (read(fd, &extra, 1) != 0) { close(fd); return -1; }
    close(fd);
    buffer[used] = 0;
    return (int)used;
}
int main(int argc, char **argv)
{
    char root[128], manifest[RPK_FIRMWARE_MANIFEST_MAX + 1], hash[65], error[256] = "";
    struct rpk_trust trust;
    struct rpk_firmware_manifest info;
    uint64_t size;
    time_t now = time(NULL);
    if (argc != 8) {
        fprintf(stderr, "usage: rpk-firmware-check ROOT AUTH AUTH_SIG MANIFEST MANIFEST_SIG IMAGE EXPECTED_DEVICE\n");
        return 2;
    }
    int root_size = read_regular(argv[1], root, sizeof(root));
    int manifest_size = read_regular(argv[4], manifest, sizeof(manifest));
    if (root_size != 65 || root[64] != '\n' || manifest_size <= 0 || now < 1609459200) {
        fprintf(stderr, "invalid root, manifest or system clock\n");
        return 1;
    }
    root[64] = 0;
    if (rpk_trust_load(root, argv[2], argv[3], 0, (uint64_t)now, &trust, error, sizeof(error)) ||
        rpk_verify_firmware_manifest(&trust, argv[4], argv[5], error, sizeof(error)) ||
        rpk_firmware_manifest_parse(manifest, (size_t)manifest_size, &info, error, sizeof(error)))
        goto failed;
    if (strcmp(info.board, "rtl9607cv2") || strcmp(info.device, argv[7]) ||
        info.expires <= (uint64_t)now) {
        snprintf(error, sizeof(error), "firmware target or expiry mismatch");
        goto failed;
    }
    if (rpk_sha256_file_limit(argv[6], RPK_FIRMWARE_MAX_BYTES, hash, &size, error, sizeof(error)) ||
        size != info.image_size || strcmp(hash, info.sha256)) {
        snprintf(error, sizeof(error), "firmware SHA-256 or size mismatch");
        goto failed;
    }
    if (rpk_firmware_image_check(argv[6], size, error, sizeof(error))) goto failed;
    printf("VERIFIED firmware sequence=%llu kernel=%s bytes=%llu sha256=%s\n",
           (unsigned long long)info.sequence, info.kernel, (unsigned long long)size, hash);
    puts("Staging verification only; no installation or flash writes performed.");
    return 0;
failed:
    fprintf(stderr, "firmware rejected: %s\n", *error ? error : "verification failed");
    return 1;
}
