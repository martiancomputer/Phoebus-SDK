/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "metadata.h"
#include "rpk.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static int fail(char *e, unsigned n, const char *s) {
  if (n)
    snprintf(e, n, "%s", s);
  return -1;
}
static int number(const char *s, uint64_t *v) {
  char *end;
  errno = 0;
  if (!*s || *s == '-' || *s == '+')
    return -1;
  *v = strtoull(s, &end, 10);
  return errno || *end ? -1 : 0;
}
int rpk_sha256_file_limit(const char *p, uint64_t limit, char hex[65], uint64_t *size, char *e,
                          unsigned n) {
  unsigned char b[16384], d[32];
  unsigned dl;
  int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  struct stat st;
  EVP_MD_CTX *c = NULL;
  uint64_t total = 0;
  int rc = -1;
  if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode))
    goto out;
  c = EVP_MD_CTX_new();
  if (!c || EVP_DigestInit_ex(c, EVP_sha256(), NULL) != 1)
    goto out;
  for (;;) {
    ssize_t z = read(fd, b, sizeof b);
    if (z < 0 && errno == EINTR)
      continue;
    if (z < 0)
      goto out;
    if (!z)
      break;
    total += (unsigned)z;
    if (total > limit ||
        EVP_DigestUpdate(c, b, (size_t)z) != 1)
      goto out;
  }
  if (EVP_DigestFinal_ex(c, d, &dl) != 1 || dl != 32)
    goto out;
  for (unsigned i = 0; i < 32; i++)
    snprintf(hex + i * 2, 3, "%02x", d[i]);
  if (size)
    *size = total;
  rc = 0;
out:
  if (fd >= 0)
    close(fd);
  EVP_MD_CTX_free(c);
  return rc ? fail(e, n, "cannot hash bounded regular file") : 0;
}
int rpk_sha256_file(const char *p, char hex[65], uint64_t *size, char *e,
                    unsigned n) {
  return rpk_sha256_file_limit(p, RPK_MAX_EXPANDED_BYTES, hex, size, e, n);
}
static int safe(const char *s);
int rpk_pkginfo_parse(const char *text, size_t len, struct rpk_package *p,
                      char *e, unsigned n) {
  char *buf, *save, *line;
  unsigned seen = 0;
  if (!len || len > RPK_MAX_METADATA || memchr(text, 0, len))
    return fail(e, n, "invalid PKGINFO size");
  buf = malloc(len + 1);
  if (!buf)
    return fail(e, n, "out of memory");
  memcpy(buf, text, len);
  buf[len] = 0;
  memset(p, 0, sizeof *p);
  for (line = strtok_r(buf, "\n", &save); line;
       line = strtok_r(NULL, "\n", &save)) {
    char *sep;
    if (*line == '#' || !*line)
      continue;
    sep = strstr(line, " = ");
    if (!sep)
      goto bad;
    *sep = 0;
    char *v = sep + 3;
    size_t cap = 0;
    char *dst = NULL;
    unsigned bit = 0;
    struct field {
      const char *key;
      char *value;
      size_t size;
      unsigned bit;
    };
#define FIELD(key, field, flag)                                                \
  {                                                                            \
    key, p->field, sizeof p->field, flag                                       \
  }
    const struct field fields[] = {FIELD("pkgname", name, 1),
                                   FIELD("pkgver", version, 2),
                                   FIELD("pkgdesc", description, 4),
                                   FIELD("arch", arch, 8),
                                   FIELD("isa", isa, 16),
                                   FIELD("endian", endian, 32),
                                   FIELD("float_abi", float_abi, 64),
                                   FIELD("libc", libc, 128),
                                   FIELD("loader", loader, 256),
                                   FIELD("os_abi_min", os_abi_min, 512),
                                   FIELD("os_abi_max", os_abi_max, 1024),
                                   FIELD("kernel", kernel, 2048),
                                   FIELD("module_abi", module_abi, 4096)};
#undef FIELD
    for (unsigned j = 0; j < sizeof fields / sizeof fields[0]; j++) {
      if (!strcmp(line, fields[j].key)) {
        dst = fields[j].value;
        cap = fields[j].size;
        bit = fields[j].bit;
        break;
      }
    }
    if (dst) { /* scalar field validated below */
    } else if (!strcmp(line, "size") || !strcmp(line, "installed_bytes")) {
      uint64_t x;
      if ((seen & 8192) || number(v, &x) || x > RPK_MAX_EXPANDED_BYTES)
        goto bad;
      p->installed_bytes = x;
      seen |= 8192;
      continue;
    } else if (!strcmp(line, "file_count")) {
      uint64_t x;
      if ((seen & 16384) || number(v, &x) || x > RPK_MAX_FILES)
        goto bad;
      p->file_count = (unsigned)x;
      seen |= 16384;
      continue;
    } else if (!strcmp(line, "backup")) {
      if (p->backup_count >= RPK_MAX_BACKUPS ||
          strncmp(v, "usr/local/etc/", 14) || !safe(v) ||
          strlen(v) >= RPK_BACKUP_PATH_LEN)
        goto bad;
      size_t vl = strlen(v);
      if ((vl >= 7 && !strcmp(v + vl - 7, ".pacnew")) ||
          (vl >= 8 && !strcmp(v + vl - 8, ".pacsave")))
        goto bad;
      for (unsigned j = 0; j < p->backup_count; j++)
        if (!strcmp(p->backup[j], v))
          goto bad;
      strcpy(p->backup[p->backup_count++], v);
      continue;
    } else {
      unsigned *count = NULL;
      char (*list)[RPK_RELATION_LEN] = NULL;
      if (!strcmp(line, "depend")) {
        count = &p->depends_count;
        list = p->depends;
      } else if (!strcmp(line, "provides")) {
        count = &p->provides_count;
        list = p->provides;
      } else if (!strcmp(line, "conflict")) {
        count = &p->conflicts_count;
        list = p->conflicts;
      } else if (!strcmp(line, "group")) {
        count = &p->groups_count;
        list = p->groups;
      } else
        goto bad;
      if (*count >= RPK_MAX_RELATIONS || !*v || strlen(v) >= RPK_RELATION_LEN)
        goto bad;
      for (const char *q = v; *q; q++)
        if ((unsigned char)*q <= 32 || (unsigned char)*q > 126)
          goto bad;
      for (unsigned j = 0; j < *count; j++)
        if (!strcmp(list[j], v))
          goto bad;
      strcpy(list[(*count)++], v);
      continue;
    }
    if ((seen & bit) || !*v || strlen(v) >= cap)
      goto bad;
    for (char *q = v; *q; q++)
      if ((unsigned char)*q < 32 || (unsigned char)*q > 126)
        goto bad;
    strcpy(dst, v);
    seen |= bit;
  }
  free(buf);
  if ((seen &
       (1 | 2 | 8 | 16 | 32 | 64 | 128 | 256 | 512 | 1024 | 8192 | 16384)) !=
      (1 | 2 | 8 | 16 | 32 | 64 | 128 | 256 | 512 | 1024 | 8192 | 16384))
    return fail(e, n, "missing required PKGINFO field");
  for (const char *q = p->name; *q; q++)
    if (!((*q >= 'a' && *q <= 'z') || (*q >= '0' && *q <= '9') || *q == '-' ||
          *q == '_' || *q == '.' || *q == '+'))
      return fail(e, n, "invalid package name");
  return 0;
bad:
  free(buf);
  return fail(e, n, "invalid or duplicate PKGINFO field");
}
static int safe(const char *s) {
  if (!*s || *s == '/' || strlen(s) >= RPK_MAX_PATH)
    return 0;
  while (*s) {
    const char *q = strchr(s, '/');
    size_t k = q ? (size_t)(q - s) : strlen(s);
    if (!k || (k == 1 && s[0] == '.') || (k == 2 && !memcmp(s, "..", 2)))
      return 0;
    for (size_t i = 0; i < k; i++)
      if ((unsigned char)s[i] <= 32 || (unsigned char)s[i] > 126)
        return 0;
    if (!q)
      break;
    s = q + 1;
    if (!*s)
      return 0;
  }
  return 1;
}
struct entry {
  char path[RPK_MAX_PATH];
  char hash[65];
  uint64_t size;
  int seen;
};
static int walk(const char *root, const char *rel, struct entry *a,
                unsigned count, char *e, unsigned n) {
  char path[1024];
  snprintf(path, sizeof path, "%s/%s", root, rel);
  DIR *d = opendir(path);
  if (!d)
    return fail(e, n, "cannot scan payload");
  struct dirent *de;
  int rc = -1;
  while ((de = readdir(d))) {
    char child[RPK_MAX_PATH], full[1024];
    struct stat st;
    if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
      continue;
    int z = snprintf(child, sizeof child, "%s%s%s", rel, *rel ? "/" : "",
                     de->d_name);
    if (z < 0 || (size_t)z >= sizeof child)
      goto out;
    z = snprintf(full, sizeof full, "%s/%s", root, child);
    if (z < 0 || (size_t)z >= sizeof full || lstat(full, &st))
      goto out;
    if (S_ISDIR(st.st_mode)) {
      if (walk(root, child, a, count, e, n))
        goto out;
      continue;
    }
    if (!strcmp(child, ".PKGINFO") || !strcmp(child, ".MTREE") ||
        !strcmp(child, ".BUILDINFO"))
      continue;
    if (!S_ISREG(st.st_mode) && !S_ISLNK(st.st_mode))
      goto out;
    unsigned i;
    for (i = 0; i < count; i++)
      if (!strcmp(a[i].path, child))
        break;
    if (i == count || a[i].seen)
      goto out;
    char h[65];
    uint64_t size;
    if (S_ISLNK(st.st_mode)) {
      char target[RPK_MAX_PATH], resolved[RPK_MAX_PATH * 2];
      ssize_t z = readlink(full, target, sizeof target - 1);
      if (z <= 0 || (size_t)z >= sizeof target - 1)
        goto out;
      target[z] = 0;
      if (target[0] == '/')
        goto out;
      /* Resolve target components lexically from the link parent; never follow
       * it. */
      int r = snprintf(resolved, sizeof resolved, "%s%s%s", rel,
                       *rel ? "/" : "", target);
      if (r < 0 || (size_t)r >= sizeof resolved)
        goto out;
      unsigned depth = 0;
      char *save2, *part = strtok_r(resolved, "/", &save2);
      for (; part; part = strtok_r(NULL, "/", &save2)) {
        if (!strcmp(part, "."))
          continue;
        if (!strcmp(part, "..")) {
          if (!depth)
            goto out;
          depth--;
        } else {
          for (char *q = part; *q; q++)
            if ((unsigned char)*q <= 32 || (unsigned char)*q > 126)
              goto out;
          depth++;
        }
      }
      /* Lexical containment alone is insufficient when a target traverses
       * another symlink before a .. component. Resolve the complete chain. */
      char canonical_root[PATH_MAX], canonical_target[PATH_MAX];
      if (!realpath(root, canonical_root) || !realpath(full, canonical_target))
        goto out;
      size_t root_len = strlen(canonical_root);
      if (strncmp(canonical_root, canonical_target, root_len) ||
          (canonical_target[root_len] && canonical_target[root_len] != '/'))
        goto out;
      unsigned char digest[32];
      unsigned dl = 0;
      if (EVP_Digest(target, (size_t)z, digest, &dl, EVP_sha256(), NULL) != 1 ||
          dl != 32)
        goto out;
      for (unsigned j = 0; j < 32; j++)
        snprintf(h + j * 2, 3, "%02x", digest[j]);
      size = (uint64_t)z;
    } else if (rpk_sha256_file(full, h, &size, e, n))
      goto out;
    if (size != a[i].size || strcmp(h, a[i].hash))
      goto out;
    a[i].seen = 1;
  }
  rc = 0;
out:
  closedir(d);
  return rc ? fail(e, n, "MTREE payload mismatch or unsafe entry") : 0;
}
int rpk_mtree_verify(const char *root, const char *text, size_t len, char *e,
                     unsigned n) {
  if (len < 12 || len > RPK_MAX_METADATA || memcmp(text, "RPK-MTREE-1\n", 12) ||
      text[len - 1] != '\n' || memchr(text, 0, len))
    return fail(e, n, "invalid MTREE header");
  struct entry *a = calloc(RPK_MAX_FILES, sizeof *a);
  char *b = malloc(len + 1), *save;
  unsigned count = 0;
  int rc = -1;
  if (!a || !b)
    goto out;
  memcpy(b, text, len);
  b[len] = 0;
  for (char *s = strtok_r(b + 12, "\n", &save); s;
       s = strtok_r(NULL, "\n", &save)) {
    if (count == RPK_MAX_FILES || strlen(s) < 68 || s[64] != ' ')
      goto out;
    for (unsigned j = 0; j < 64; j++)
      if (!((s[j] >= '0' && s[j] <= '9') || (s[j] >= 'a' && s[j] <= 'f')))
        goto out;
    char *p = strchr(s + 65, ' ');
    if (!p)
      goto out;
    *p++ = 0;
    if (!safe(p) || number(s + 65, &a[count].size) ||
        a[count].size > RPK_MAX_EXPANDED_BYTES)
      goto out;
    for (unsigned j = 0; j < count; j++)
      if (!strcmp(p, a[j].path))
        goto out;
    memcpy(a[count].hash, s, 64);
    strcpy(a[count].path, p);
    count++;
  }
  if (walk(root, "", a, count, e, n))
    goto out;
  for (unsigned j = 0; j < count; j++)
    if (!a[j].seen)
      goto out;
  rc = 0;
out:
  free(a);
  free(b);
  return rc ? fail(e, n, "invalid MTREE or payload mismatch") : 0;
}
