/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "rpk.h"
#include <stdbool.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

static int mount_identity(int fd, unsigned long long *identity)
{
    char path[64], line[128];
    snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
    FILE *info = fopen(path, "re");
    if (!info) return -1;
    int result = -1;
    while (fgets(line, sizeof(line), info)) {
        if (!strncmp(line, "mnt_id:", 7) &&
            sscanf(line + 7, "%llu", identity) == 1) {
            result = 0;
            break;
        }
    }
    fclose(info);
    return result;
}

int rpk_prepare_ram(char *error, unsigned error_size)
{
    int parent = -1, target = -1, result = -1;
    const char *failure = "RAM workspace initialization failed";
    if (geteuid()) { failure = "RAM workspace requires root"; goto out; }
    parent = open("/run", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    struct statfs fs;
    if (parent < 0 || fstatfs(parent, &fs) ||
        (fs.f_type != TMPFS_MAGIC && (unsigned long)fs.f_type != (unsigned long)RAMFS_MAGIC)) {
        failure = "/run must be memory-backed"; goto out;
    }
    if (mkdirat(parent, "rpk", 0755) && errno != EEXIST) goto out;
    target = openat(parent, "rpk", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (target < 0) goto out;
    unsigned long long before, after;
    if (mount_identity(parent, &before) || mount_identity(target, &after)) {
        failure = "mount identity unavailable"; goto out;
    }
    if (before == after) {
        int duplicate = dup(target);
        if (duplicate < 0) goto out;
        DIR *directory = fdopendir(duplicate);
        if (!directory) { close(duplicate); goto out; }
        bool empty = true;
        struct dirent *entry;
        errno = 0;
        while ((entry = readdir(directory))) {
            if (entry->d_name[0] != '.' ||
                (entry->d_name[1] &&
                 (entry->d_name[1] != '.' || entry->d_name[2]))) empty = false;
        }
        int read_error = errno;
        closedir(directory);
        if (!empty || read_error) { failure = "RAM mountpoint is not empty"; goto out; }
        char path[64];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", target);
        if (mount("rpk", path, "tmpfs", MS_NOSUID | MS_NODEV,
                  "size=25165824,mode=0755")) goto out;
        close(target);
        target = openat(parent, "rpk", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    }
    if (target < 0 || fstatfs(target, &fs) || fs.f_type != TMPFS_MAGIC ||
        (uint64_t)fs.f_blocks * (uint64_t)fs.f_bsize > RPK_TMPFS_BYTES ||
        !(fs.f_flags & MS_NOSUID) || !(fs.f_flags & MS_NODEV)) {
        failure = "existing RAM mount violates size or mount policy"; goto out;
    }
    result = 0;
out:
    if (result && error_size) snprintf(error, error_size, "%s", failure);
    if (target >= 0) close(target);
    if (parent >= 0) close(parent);
    return result;
}
