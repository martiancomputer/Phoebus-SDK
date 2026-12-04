/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "elf.h"
#include "rpk.h"
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
static int fail(char *e, unsigned n, const char *s) {
  if (n)
    snprintf(e, n, "%s", s);
  return -1;
}
static uint16_t u16(const unsigned char *p) {
  return (uint16_t)((unsigned)p[0] << 8 | p[1]);
}
static uint32_t u32(const unsigned char *p) {
  return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 |
         p[3];
}
static int span(size_t n, uint32_t off, uint32_t size) {
  return off <= n && size <= n - off;
}
static int runpath(const char *s, const char *relative, const char *root) {
  unsigned base = 0;
  for (const char *q = relative; *q; q++)
    if (*q == '/')
      base++;
  if (!*s)
    return -1;
  while (*s) {
    const char *end = strchr(s, ':');
    size_t len = end ? (size_t)(end - s) : strlen(s);
    if (len < 7 || memcmp(s, "$ORIGIN", 7) || (len > 7 && s[7] != '/'))
      return -1;
    unsigned depth = base;
    size_t pos = 7;
    while (pos < len) {
      if (s[pos++] != '/')
        return -1;
      size_t start = pos;
      while (pos < len && s[pos] != '/')
        pos++;
      size_t z = pos - start;
      if (!z)
        return -1;
      if (z == 1 && s[start] == '.')
        continue;
      if (z == 2 && !memcmp(s + start, "..", 2)) {
        if (!depth)
          return -1;
        depth--;
      } else {
        for (size_t i = start; i < pos; i++)
          if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') ||
                (s[i] >= '0' && s[i] <= '9') || strchr("._+-", s[i])))
            return -1;
        depth++;
      }
    }
    char parent[RPK_MAX_PATH], path[1024], canonical_root[PATH_MAX],
        canonical_path[PATH_MAX];
    if (strlen(relative) >= sizeof parent)
      return -1;
    strcpy(parent, relative);
    char *slash = strrchr(parent, '/');
    if (slash)
      *slash = 0;
    else
      parent[0] = 0;
    int z = snprintf(path, sizeof path, "%s/%s%.*s", root, parent,
                     (int)(len - 7), s + 7);
    if (z < 0 || (size_t)z >= sizeof path || !realpath(root, canonical_root) ||
        !realpath(path, canonical_path))
      return -1;
    size_t rl = strlen(canonical_root);
    struct stat st;
    if (strncmp(canonical_root, canonical_path, rl) ||
        (canonical_path[rl] && canonical_path[rl] != '/') ||
        stat(canonical_path, &st) || !S_ISDIR(st.st_mode))
      return -1;
    if (!end)
      break;
    s = end + 1;
    if (!*s)
      return -1;
  }
  return 0;
}
static int abiflags(const unsigned char *b, size_t n, uint32_t off,
                    uint32_t size) {
  return !span(n, off, size) || size < 24 || u16(b + off) != 0 ||
                 b[off + 2] != 32 || (b[off + 3] != 1 && b[off + 3] != 2) ||
                 b[off + 4] != 1 || b[off + 5] != 1 || b[off + 6] != 0 ||
                 b[off + 7] != 5
             ? -1
             : 0;
}
static int check(const unsigned char *b, size_t n, const char *relative,
                 const char *root) {
  if (n < 4 || memcmp(b, "\177ELF", 4))
    return 0;
  if (n < 52 || b[4] != 1 || b[5] != 2 || b[6] != 1 || u16(b + 18) != 8 ||
      u32(b + 20) != 1 || (u16(b + 16) != 2 && u16(b + 16) != 3) ||
      u16(b + 40) != 52)
    return -1;
  uint32_t flags = u32(b + 36), arch = flags & 0xf0000000u;
  if ((arch != 0x50000000u && arch != 0x70000000u) ||
      (flags & (0x20u | 0x200u | 0x06000000u)) || (flags & 0xf000u) != 0x1000u)
    return -1;
  uint32_t po = u32(b + 28), so = u32(b + 32);
  unsigned pc = u16(b + 44), sc = u16(b + 48);
  int abi = 0;
  uint32_t dynoff = 0, dynsize = 0;
  if (pc > 128 || sc > 1024 || (pc && u16(b + 42) != 32) ||
      (sc && u16(b + 46) != 40) || !span(n, po, pc * 32u) ||
      !span(n, so, sc * 40u))
    return -1;
  for (unsigned i = 0; i < pc; i++) {
    const unsigned char *p = b + po + i * 32;
    uint32_t type = u32(p), off = u32(p + 4), size = u32(p + 16);
    if (!span(n, off, size))
      return -1;
    if (type == 3) {
      static const char interp[] = "/lib/ld.so.1";
      if (size != sizeof interp || memcmp(b + off, interp, sizeof interp))
        return -1;
    }
    if (type == 2) {
      if (dynsize || !size || size % 8)
        return -1;
      dynoff = off;
      dynsize = size;
    }
    if (type == 0x70000003u) {
      if (abiflags(b, n, off, size))
        return -1;
      abi = 1;
    }
  }
  for (unsigned i = 0; i < sc; i++) {
    const unsigned char *s = b + so + i * 40;
    if (u32(s + 4) == 0x7000002au) {
      if (abiflags(b, n, u32(s + 16), u32(s + 20)))
        return -1;
      abi = 1;
    }
  }
  if (!abi)
    return -1;
  if (dynsize) {
    uint32_t straddr = 0, strsize = 0, stroff = 0;
    int ended = 0, found = 0;
    for (uint32_t i = 0; i < dynsize; i += 8) {
      uint32_t tag = u32(b + dynoff + i), val = u32(b + dynoff + i + 4);
      if (!tag) {
        ended = 1;
        break;
      }
      if (tag == 5)
        straddr = val;
      if (tag == 10)
        strsize = val;
      if (tag == 15)
        return -1;
    }
    if (!ended || !strsize)
      return -1;
    for (unsigned i = 0; i < pc; i++) {
      const unsigned char *p = b + po + i * 32;
      uint32_t va = u32(p + 8), sz = u32(p + 16), off = u32(p + 4);
      if (u32(p) == 1 && straddr >= va &&
          (uint64_t)straddr + strsize <= (uint64_t)va + sz) {
        if (found)
          return -1;
        stroff = off + (straddr - va);
        found = 1;
      }
    }
    if (!found || !span(n, stroff, strsize))
      return -1;
    for (uint32_t i = 0; i < dynsize; i += 8) {
      uint32_t tag = u32(b + dynoff + i), val = u32(b + dynoff + i + 4);
      if (!tag)
        break;
      if (tag == 1 || tag == 14 || tag == 29) {
        if (val >= strsize)
          return -1;
        const char *s = (const char *)b + stroff + val;
        if (!memchr(s, 0, strsize - val))
          return -1;
        if (tag == 29) {
          if (runpath(s, relative, root))
            return -1;
        } else if (!*s || strchr(s, '/') || strchr(s, '$'))
          return -1;
      }
    }
  }
  return 0;
}
static int walk(const char *root, const char *rel, unsigned depth,
                unsigned *files, char *e, unsigned n) {
  if (depth > 32)
    return fail(e, n, "ELF directory depth limit");
  char path[1024];
  int z = snprintf(path, sizeof path, "%s%s%s", root, *rel ? "/" : "", rel);
  if (z < 0 || (size_t)z >= sizeof path)
    return fail(e, n, "ELF path limit");
  struct stat st;
  if (lstat(path, &st))
    return fail(e, n, "cannot inspect ELF payload");
  if (S_ISLNK(st.st_mode))
    return 0;
  if (S_ISDIR(st.st_mode)) {
    DIR *d = opendir(path);
    if (!d)
      return fail(e, n, "cannot scan ELF tree");
    int rc = 0;
    struct dirent *de;
    while ((de = readdir(d))) {
      if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
        continue;
      char child[RPK_MAX_PATH];
      z = snprintf(child, sizeof child, "%s%s%s", rel, *rel ? "/" : "",
                   de->d_name);
      if (z < 0 || (size_t)z >= sizeof child ||
          walk(root, child, depth + 1, files, e, n)) {
        rc = -1;
        break;
      }
    }
    closedir(d);
    return rc;
  }
  if (!S_ISREG(st.st_mode) || ++*files > RPK_MAX_FILES || st.st_size < 0 ||
      (uint64_t)st.st_size > RPK_MAX_EXPANDED_BYTES)
    return fail(e, n, "invalid bounded ELF payload");
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0)
    return fail(e, n, "cannot open ELF payload");
  unsigned char magic[4];
  ssize_t got = pread(fd, magic, 4, 0);
  if (got < 0) {
    close(fd);
    return fail(e, n, "cannot read ELF payload");
  }
  if (got < 4 || memcmp(magic, "\177ELF", 4)) {
    close(fd);
    return 0;
  }
  void *b = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  if (b == MAP_FAILED) {
    close(fd);
    return fail(e, n, "cannot map ELF payload");
  }
  int rc = check(b, (size_t)st.st_size, rel, root);
  munmap(b, (size_t)st.st_size);
  close(fd);
  return rc ? fail(e, n,
                   "ELF incompatible ISA, float ABI, interpreter or library "
                   "path")
            : 0;
}
int rpk_elf_validate_tree(const char *root, char *e, unsigned n) {
  unsigned files = 0;
  return walk(root, "", 0, &files, e, n);
}
