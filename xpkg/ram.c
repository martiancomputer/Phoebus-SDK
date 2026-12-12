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

static int prepare_area(const char *name, unsigned bytes, unsigned mode,
                        unsigned long extra_flags, char *error, unsigned error_size)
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
    if (mkdirat(parent, name, mode) && errno != EEXIST) goto out;
    target = openat(parent, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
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
        char options[80];
        snprintf(options,sizeof(options),"size=%u,mode=%o",bytes,mode);
        if (mount(name, path, "tmpfs", MS_NOSUID | MS_NODEV | extra_flags,
                  options)) goto out;
        close(target);
        target = openat(parent, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    }
    if (target < 0 || fstatfs(target, &fs) || fs.f_type != TMPFS_MAGIC ||
        (uint64_t)fs.f_blocks * (uint64_t)fs.f_bsize > bytes ||
        !(fs.f_flags & MS_NOSUID) || !(fs.f_flags & MS_NODEV) ||
        (fs.f_flags & extra_flags) != extra_flags) {
        failure = "existing RAM mount violates size or mount policy"; goto out;
    }
    struct stat permissions;
    if (fstat(target,&permissions) || permissions.st_uid ||
        (permissions.st_mode & 0777) != mode) {
        failure = "RAM staging ownership or permissions invalid";
        goto out;
    }
    result = 0;
out:
    if (result && error_size) snprintf(error, error_size, "%s", failure);
    if (target >= 0) close(target);
    if (parent >= 0) close(parent);
    return result;
}

static int prepare_persistent(char *error, unsigned size)
{
    int data = -1, store = -1, run = -1, target = -1, result = -1;
    const char *failure = "persistent XPKG workspace unavailable";
    struct statfs fs;
    struct stat source, destination;
    data = open("/data", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (data < 0 || fstatfs(data,&fs) || (unsigned long)fs.f_type != 0x24051905 ||
        fstat(data,&source) || source.st_uid || (source.st_mode & 0022)) goto out;
    int created_store = mkdirat(data,"xpkg",0700);
    if (created_store && errno != EEXIST) goto out;
    if (fsync(data)) goto out;
    store = openat(data,"xpkg",O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (store >= 0 && !created_store && (fchmod(store,0755) || fsync(store))) goto out;
    if (store < 0 || fstat(store,&source) || source.st_uid ||
        (source.st_mode & 0777) != 0755) goto out;
    run = open("/run", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (run < 0 || fstatfs(run,&fs) || fs.f_type != TMPFS_MAGIC) goto out;
    if (mkdirat(run,"rpk",0755) && errno != EEXIST) goto out;
    target = openat(run,"rpk",O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (target < 0 || fstat(target,&destination)) goto out;
    if (source.st_dev != destination.st_dev || source.st_ino != destination.st_ino) {
        unsigned long long parent_mount, target_mount;
        if (mount_identity(run,&parent_mount) || mount_identity(target,&target_mount) ||
            parent_mount != target_mount) {
            failure = "existing volatile package workspace requires explicit migration"; goto out;
        }
        int duplicate = dup(target);
        if (duplicate < 0) goto out;
        DIR *entries = fdopendir(duplicate);
        if (!entries) { close(duplicate); goto out; }
        bool empty = true;
        struct dirent *entry;
        errno = 0;
        while ((entry = readdir(entries)))
            if (strcmp(entry->d_name,".") && strcmp(entry->d_name,"..")) empty = false;
        int saved = errno;
        closedir(entries);
        if (!empty || saved) goto out;
        char from[64], to[64];
        snprintf(from,sizeof(from),"/proc/self/fd/%d",store);
        snprintf(to,sizeof(to),"/proc/self/fd/%d",target);
        if (mount(from,to,NULL,MS_BIND,NULL)) goto out;
        close(target);
        target = openat(run,"rpk",O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (target < 0) goto out;
        snprintf(to,sizeof(to),"/proc/self/fd/%d",target);
        if (mount(NULL,to,NULL,MS_REMOUNT | MS_BIND | MS_NODEV | MS_NOSUID,NULL)) goto out;
    }
    if (fstat(target,&destination) || source.st_dev != destination.st_dev ||
        source.st_ino != destination.st_ino || fstatfs(target,&fs) ||
        !(fs.f_flags & MS_NOSUID) || !(fs.f_flags & MS_NODEV) || (fs.f_flags & MS_RDONLY)) goto out;
    result = 0;
out:
    if (target >= 0) close(target);
    if (run >= 0) close(run);
    if (store >= 0) close(store);
    if (data >= 0) close(data);
    if (result && size) snprintf(error,size,"%s",failure);
    return result;
}
int rpk_prepare_ram(char *error, unsigned size)
{
    int marker = open("/etc/persistent-config-required",O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (marker >= 0) {
        close(marker);
        if (geteuid()) {
            if (size) snprintf(error,size,"XPKG workspace requires root");
            return -1;
        }
        return prepare_persistent(error,size);
    }
    if (errno != ENOENT) {
        if (size) snprintf(error,size,"cannot check XPKG storage policy");
        return -1;
    }
    return prepare_area("rpk",RPK_TMPFS_BYTES,0755,0,error,size);
}
int rpk_prepare_firmware_ram(char *error, unsigned size)
{
    return prepare_area("rpk-firmware",64u*1024u*1024u,0700,MS_NOEXEC,error,size);
}
