/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "security.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

static int private_child(int parent, const char *name)
{
    int created = mkdirat(parent, name, 0700);
    if (created && errno != EEXIST) return -1;
    if (!created && fsync(parent)) return -1;
    int fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd < 0) return -1;
    if (fstat(fd, &st) || st.st_uid || (st.st_mode & 0077)) {
        close(fd);
        errno = EPERM;
        return -1;
    }
    return fd;
}
int rpk_security_prepare(const char *ram_root, struct rpk_security_paths *paths,
                         char *error, unsigned size)
{
    int marker = open("/etc/persistent-config-required", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (marker < 0 && errno != ENOENT) goto failed;
    if (marker >= 0) {
        close(marker);
        int data = open("/data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        struct statfs fs;
        struct stat st;
        if (data < 0) goto failed;
        if (fstatfs(data, &fs) || (unsigned long)fs.f_type != 0x24051905 ||
            fstat(data, &st) || st.st_uid || (st.st_mode & 0022)) {
            close(data);
            goto failed;
        }
        int rpk = private_child(data, "rpk");
        close(data);
        if (rpk < 0) goto failed;
        int security = private_child(rpk, "security");
        close(rpk);
        if (security < 0) goto failed;
        close(security);
        strcpy(paths->root, "/data/rpk/security");
    } else {
        if (!ram_root || strlen(ram_root) >= sizeof(paths->root)) goto failed;
        strcpy(paths->root, ram_root);
    }
#define SET(field, suffix) \
    if (snprintf(paths->field, sizeof(paths->field), "%s/%s", paths->root, suffix) >= (int)sizeof(paths->field)) goto failed
    SET(generations, "trust");
    SET(lock, "trust.lock");
    SET(accepted, "trust.accepted");
    SET(temporary, "trust.new");
    SET(current, "trust-current");
    SET(current_temporary, ".trust-new");
    SET(snapshot, "snapshot.accepted");
    SET(firmware, "firmware.accepted");
#undef SET
    return 0;
failed:
    if (size) snprintf(error, size, "protected RPK security storage unavailable");
    return -1;
}
