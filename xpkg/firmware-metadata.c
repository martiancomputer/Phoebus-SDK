/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "firmware.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int fail(char *error, unsigned size, const char *message)
{
    if (size) snprintf(error, size, "%s", message);
    return -1;
}
static int field(char **cursor, const char *name, char *value, size_t capacity)
{
    char *line = strsep(cursor, "\n");
    size_t prefix = strlen(name);
    if (!line || strncmp(line, name, prefix) || line[prefix] != ' ') return -1;
    const char *text = line + prefix + 1;
    size_t length = strlen(text);
    if (!length || length >= capacity) return -1;
    for (size_t i = 0; i < length; i++)
        if ((unsigned char)text[i] <= 32 || (unsigned char)text[i] >= 127) return -1;
    memcpy(value, text, length + 1);
    return 0;
}
static int decimal(const char *text, uint64_t *value)
{
    if (!*text || strspn(text, "0123456789") != strlen(text)) return -1;
    char *end;
    errno = 0;
    unsigned long long parsed = strtoull(text, &end, 10);
    if (errno || *end) return -1;
    *value = parsed;
    return 0;
}
static int hexadecimal(const char *text)
{
    return strlen(text) == 64 && strspn(text, "0123456789abcdef") == 64;
}
int rpk_firmware_manifest_parse(const void *bytes, size_t length,
                                struct rpk_firmware_manifest *manifest,
                                char *error, unsigned error_size)
{
    char text[RPK_FIRMWARE_MANIFEST_MAX + 1], value[64], format[32];
    if (!bytes || !length || length > RPK_FIRMWARE_MANIFEST_MAX ||
        memchr(bytes, 0, length) || ((const char *)bytes)[length - 1] != '\n')
        return fail(error, error_size, "invalid firmware manifest framing");
    memcpy(text, bytes, length);
    text[length] = 0;
    char *cursor = text;
    char *header = strsep(&cursor, "\n");
    if (!header || strcmp(header, "RPK-FIRMWARE-1")) goto invalid;
    memset(manifest, 0, sizeof(*manifest));
    if (field(&cursor, "sequence", value, sizeof(value)) ||
        decimal(value, &manifest->sequence) || !manifest->sequence ||
        field(&cursor, "expires", value, sizeof(value)) ||
        decimal(value, &manifest->expires) || !manifest->expires ||
        field(&cursor, "board", manifest->board, sizeof(manifest->board)) ||
        field(&cursor, "device", manifest->device, sizeof(manifest->device)) ||
        field(&cursor, "calibration", manifest->calibration, sizeof(manifest->calibration)) ||
        field(&cursor, "format", format, sizeof(format)) || strcmp(format, "uimage") ||
        field(&cursor, "os_abi", manifest->os_abi, sizeof(manifest->os_abi)) ||
        field(&cursor, "libc", manifest->libc, sizeof(manifest->libc)) ||
        field(&cursor, "loader", manifest->loader, sizeof(manifest->loader)) ||
        field(&cursor, "kernel", manifest->kernel, sizeof(manifest->kernel)) ||
        field(&cursor, "module_abi", manifest->module_abi, sizeof(manifest->module_abi)) ||
        field(&cursor, "sha256", manifest->sha256, sizeof(manifest->sha256)) ||
        field(&cursor, "size", value, sizeof(value)) || decimal(value, &manifest->image_size) ||
        manifest->image_size <= 64 || manifest->image_size > RPK_FIRMWARE_MAX_BYTES ||
        !hexadecimal(manifest->device) || !hexadecimal(manifest->calibration) ||
        !hexadecimal(manifest->module_abi) || !hexadecimal(manifest->sha256) ||
        !cursor || *cursor)
        goto invalid;
    return 0;
invalid:
    return fail(error, error_size, "invalid firmware manifest schema");
}
static uint32_t be32(const unsigned char *bytes)
{
    return (uint32_t)bytes[0] << 24 | (uint32_t)bytes[1] << 16 |
           (uint32_t)bytes[2] << 8 | bytes[3];
}
static uint32_t crc_update(uint32_t crc, const unsigned char *bytes, size_t length)
{
    static uint32_t table[256];
    static int initialized;
    if (!initialized) {
        for (unsigned i = 0; i < 256; i++) {
            uint32_t value = i;
            for (unsigned bit = 0; bit < 8; bit++)
                value = value & 1 ? (value >> 1) ^ 0xedb88320u : value >> 1;
            table[i] = value;
        }
        initialized = 1;
    }
    for (size_t i = 0; i < length; i++) crc = table[(crc ^ bytes[i]) & 255] ^ (crc >> 8);
    return crc;
}
int rpk_firmware_image_check_fd(int fd, uint64_t expected,
                              char *error, unsigned error_size)
{
    struct stat st;
    unsigned char header[64], buffer[65536];
    int result = -1;
    if (fd < 0) return fail(error, error_size, "firmware image unavailable");
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 64 ||
        (uint64_t)st.st_size != expected || expected > RPK_FIRMWARE_MAX_BYTES ||
        pread(fd, header, sizeof(header), 0) != sizeof(header)) goto out;
    uint32_t header_crc = be32(header + 4), data_crc = be32(header + 24);
    uint32_t load = be32(header + 16), entry = be32(header + 20);
    memset(header + 4, 0, 4);
    if (be32(header) != 0x27051956 || be32(header + 12) != expected - 64 ||
        (crc_update(UINT32_MAX, header, sizeof(header)) ^ UINT32_MAX) != header_crc ||
        header[28] != 5 || header[29] != 5 || header[30] != 2 ||
        (header[31] != 0 && header[31] != 1 && header[31] != 3) ||
        load < 0x80000000u || load >= 0x82000000u ||
        entry < 0x80000000u || entry >= 0x82000000u) goto out;
    uint64_t position = 64;
    uint32_t crc = UINT32_MAX;
    while (position < expected) {
        size_t amount = expected - position > sizeof(buffer) ? sizeof(buffer) : (size_t)(expected - position);
        ssize_t got = pread(fd, buffer, amount, (off_t)position);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) goto out;
        crc = crc_update(crc, buffer, (size_t)got);
        position += (size_t)got;
    }
    if ((crc ^ UINT32_MAX) != data_crc) goto out;
    result = 0;
out:
    return result ? fail(error, error_size, "firmware image format, size or CRC invalid") : 0;
}

int rpk_firmware_image_check(const char *path, uint64_t expected, char *error, unsigned size)
{
 int fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
 if(fd<0)return fail(error,size,"firmware image unavailable");
 int rc=rpk_firmware_image_check_fd(fd,expected,error,size);
 close(fd);return rc;
}
