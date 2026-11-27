/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "config.h"
#include "rpk.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <sys/vfs.h>
#include <unistd.h>
#ifndef RPK_CONFIG_ROOT
#define RPK_CONFIG_ROOT "/run/rpk"
#endif
#ifndef RPK_CONFIG_OWNER
#define RPK_CONFIG_OWNER 0
#endif
#define CONFIG_BYTES (1024u * 1024u)
static int fail(char *e, unsigned n, const char *s) {
  if (n)
    snprintf(e, n, "%s", s);
  return -1;
}
static int safe(const char *p) {
  if (!p || !*p || *p == '/' || strlen(p) >= RPK_BACKUP_PATH_LEN)
    return 0;
  while (*p) {
    const char *s = strchr(p, '/');
    size_t n = s ? (size_t)(s - p) : strlen(p);
    if (!n || (n == 1 && p[0] == '.') || (n == 2 && !memcmp(p, "..", 2)))
      return 0;
    for (size_t i = 0; i < n; i++)
      if ((unsigned char)p[i] <= 32 || (unsigned char)p[i] > 126)
        return 0;
    if (!s)
      break;
    p = s + 1;
    if (!*p)
      return 0;
  }
  return 1;
}
static int owned_dir(int fd) {
  struct stat st;
  return fstat(fd, &st) || !S_ISDIR(st.st_mode) ||
                 st.st_uid != RPK_CONFIG_OWNER || (st.st_mode & 022)
             ? -1
             : 0;
}
/* Every component is opened relative to a held directory descriptor. */
static int absolute_dir(const char *path) {
  if (!path || *path != '/')
    return -1;
  int fd = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0)
    return -1;
  char *copy = strdup(path + 1), *save;
  if (!copy) {
    close(fd);
    return -1;
  }
  for (char *p = strtok_r(copy, "/", &save); p;
       p = strtok_r(NULL, "/", &save)) {
    if (!strcmp(p, ".") || !strcmp(p, "..")) {
      close(fd);
      free(copy);
      return -1;
    }
    int next = openat(fd, p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(fd);
    fd = next;
    if (fd < 0)
      break;
  }
  free(copy);
  return fd;
}
static int child_dir(int fd, const char *name, int create) {
  int next;
  if (create && mkdirat(fd, name, 0755) && errno != EEXIST)
    return -1;
  next = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (next < 0)
    return -1;
  if (owned_dir(next)) {
    close(next);
    return -1;
  }
  return next;
}
static int parent(int base, const char *relative, int create,
                  char leaf[RPK_BACKUP_PATH_LEN]) {
  if (!safe(relative))
    return -1;
  char copy[RPK_BACKUP_PATH_LEN], *save;
  strcpy(copy, relative);
  int fd = dup(base);
  if (fd < 0)
    return -1;
  char *p = strtok_r(copy, "/", &save);
  while (p) {
    char *next = strtok_r(NULL, "/", &save);
    if (!next) {
      strcpy(leaf, p);
      return fd;
    }
    int child = child_dir(fd, p, create);
    close(fd);
    fd = child;
    if (fd < 0)
      return -1;
    p = next;
  }
  close(fd);
  return -1;
}
static int mutable_root(void) {
  int root = absolute_dir(RPK_CONFIG_ROOT);
  struct statfs fs;
  if (root < 0)
    return -1;
  if (owned_dir(root) || fstatfs(root, &fs) ||
      (unsigned long)fs.f_type != TMPFS_MAGIC) {
    close(root);
    return -1;
  }
  int fd = child_dir(root, "etc", 1);
  close(root);
  return fd;
}
static int regular(int dir, const char *leaf, uint64_t *bytes, mode_t *mode) {
  int fd = openat(dir, leaf, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  struct stat st;
  if (fd < 0)
    return -1;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != RPK_CONFIG_OWNER ||
      (st.st_mode & 022) || st.st_size < 0 ||
      (uint64_t)st.st_size > CONFIG_BYTES) {
    close(fd);
    errno = EINVAL;
    return -1;
  }
  *bytes = (uint64_t)st.st_size;
  *mode = st.st_mode & 0644;
  return fd;
}
static int equal(int a, int b) {
  unsigned char x[8192], y[8192];
  off_t offset = 0;
  for (;;) {
    ssize_t nx = pread(a, x, sizeof x, offset),
            ny = pread(b, y, sizeof y, offset);
    if (nx < 0 && errno == EINTR)
      continue;
    if (nx < 0 || ny < 0 || nx != ny)
      return 0;
    if (!nx)
      return 1;
    if (memcmp(x, y, (size_t)nx))
      return 0;
    offset += nx;
  }
}
static int write_atomic(int dir, const char *leaf, int source, uint64_t bytes,
                        mode_t mode) {
  struct statvfs fs;
  struct sysinfo mem;
  struct stat existing;
  if (fstatvfs(dir, &fs) || sysinfo(&mem) ||
      (uint64_t)fs.f_bavail * fs.f_frsize < bytes + 1024 * 1024 ||
      ((uint64_t)mem.freeram + mem.bufferram) * mem.mem_unit <
          bytes + 16 * 1024 * 1024)
    return -1;
  if (!fstatat(dir, leaf, &existing, AT_SYMLINK_NOFOLLOW)) {
    if (!S_ISREG(existing.st_mode) || existing.st_uid != RPK_CONFIG_OWNER ||
        (existing.st_mode & 022))
      return -1;
  } else if (errno != ENOENT)
    return -1;
  unsigned char random[8];
  int randomfd = open("/dev/urandom", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (randomfd < 0)
    return -1;
  ssize_t nr = read(randomfd, random, sizeof random);
  close(randomfd);
  if (nr != (ssize_t)sizeof random)
    return -1;
  char temp[64];
  snprintf(temp, sizeof temp, ".rpk-config-%02x%02x%02x%02x%02x%02x%02x%02x",
           random[0], random[1], random[2], random[3], random[4], random[5],
           random[6], random[7]);
  int fd = openat(dir, temp,
                  O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0)
    return -1;
  int rc = -1;
  uint64_t offset = 0;
  unsigned char buffer[8192];
  while (offset < bytes) {
    size_t want = bytes - offset > sizeof buffer ? sizeof buffer
                                                 : (size_t)(bytes - offset);
    ssize_t z = pread(source, buffer, want, (off_t)offset);
    if (z < 0 && errno == EINTR)
      continue;
    if (z <= 0)
      goto out;
    size_t done = 0;
    while (done < (size_t)z) {
      ssize_t w = write(fd, buffer + done, (size_t)z - done);
      if (w < 0 && errno == EINTR)
        continue;
      if (w <= 0)
        goto out;
      done += (size_t)w;
    }
    offset += (uint64_t)z;
  }
  if (fchmod(fd, mode) || fsync(fd) || renameat(dir, temp, dir, leaf) ||
      fsync(dir))
    goto out;
  rc = 0;
out:
  close(fd);
  if (rc)
    unlinkat(dir, temp, 0);
  return rc;
}
int rpk_config_target(const struct rpk_package *p, const char *relative,
                      char *out, unsigned n) {
  if (!p || p->backup_count > RPK_MAX_BACKUPS || !safe(relative))
    return -1;
  for (unsigned i = 0; i < p->backup_count; i++) {
    if (!safe(p->backup[i]) || strncmp(p->backup[i], "usr/local/etc/", 14))
      return -1;
    if (!strcmp(relative, p->backup[i])) {
      int z = snprintf(out, n, RPK_CONFIG_ROOT "/etc/%s", relative);
      return z < 0 || (unsigned)z >= n ? -1 : 1;
    }
  }
  return 0;
}
int rpk_config_prepare(const struct rpk_package *p, const char *store, char *e,
                       unsigned n) {
  if (!p || p->backup_count > RPK_MAX_BACKUPS)
    return fail(e, n, "invalid configuration declaration");
  if (!p->backup_count)
    return 0;
  int root = mutable_root(), src = absolute_dir(store), rc = -1;
  if (root < 0 || src < 0 || owned_dir(src))
    goto out;
  for (unsigned i = 0; i < p->backup_count; i++) {
    char leaf[RPK_BACKUP_PATH_LEN], sourceleaf[RPK_BACKUP_PATH_LEN],
        target[512];
    int pd = -1, sd = -1, in = -1, current = -1;
    uint64_t bytes, oldbytes;
    mode_t mode, oldmode;
    if (rpk_config_target(p, p->backup[i], target, sizeof target) != 1)
      goto entry_out;
    sd = parent(src, p->backup[i], 0, sourceleaf);
    pd = parent(root, p->backup[i], 1, leaf);
    if (sd < 0 || pd < 0)
      goto entry_out;
    in = regular(sd, sourceleaf, &bytes, &mode);
    if (in < 0)
      goto entry_out;
    current = regular(pd, leaf, &oldbytes, &oldmode);
    if (current < 0) {
      if (errno != ENOENT || write_atomic(pd, leaf, in, bytes, 0644))
        goto entry_out;
    } else if (!equal(in, current)) {
      char pacnew[RPK_BACKUP_PATH_LEN + 8];
      snprintf(pacnew, sizeof pacnew, "%s.pacnew", leaf);
      if (write_atomic(pd, pacnew, in, bytes, 0644))
        goto entry_out;
    }
    close(in);
    if (current >= 0)
      close(current);
    close(sd);
    close(pd);
    continue;
  entry_out:
    if (in >= 0)
      close(in);
    if (current >= 0)
      close(current);
    if (sd >= 0)
      close(sd);
    if (pd >= 0)
      close(pd);
    goto out;
  }
  rc = 0;
out:
  if (root >= 0)
    close(root);
  if (src >= 0)
    close(src);
  return rc ? fail(e, n, "cannot preserve bounded RAM package configuration")
            : 0;
}
int rpk_config_removed(const struct rpk_package *p, char *e, unsigned n) {
  if (!p || p->backup_count > RPK_MAX_BACKUPS)
    return fail(e, n, "invalid removed configuration declaration");
  if (!p->backup_count)
    return 0;
  int root = mutable_root(), rc = -1;
  if (root < 0)
    goto out;
  for (unsigned i = 0; i < p->backup_count; i++) {
    char leaf[RPK_BACKUP_PATH_LEN], target[512];
    if (rpk_config_target(p, p->backup[i], target, sizeof target) != 1)
      goto out;
    int dir = parent(root, p->backup[i], 0, leaf);
    if (dir < 0) {
      if (errno == ENOENT)
        continue;
      goto out;
    }
    uint64_t bytes;
    mode_t mode;
    int in = regular(dir, leaf, &bytes, &mode);
    if (in < 0) {
      int saved = errno;
      close(dir);
      if (saved == ENOENT)
        continue;
      goto out;
    }
    char pacsave[RPK_BACKUP_PATH_LEN + 9];
    snprintf(pacsave, sizeof pacsave, "%s.pacsave", leaf);
    int z = write_atomic(dir, pacsave, in, bytes, mode);
    close(in);
    close(dir);
    if (z)
      goto out;
  }
  rc = 0;
out:
  if (root >= 0)
    close(root);
  return rc ? fail(e, n, "cannot save removed RAM package configuration") : 0;
}
