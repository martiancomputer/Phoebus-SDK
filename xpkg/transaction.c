/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "transaction.h"
#include "security.h"
#include "memory.h"
#include "config.h"
#include "elf.h"
#include "planner.h"
#include "rpk.h"
#include "services.h"
#include "trust.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <sys/timex.h>
#include <time.h>
#include <unistd.h>
#define ROOT "/run/rpk"
static char generation_source[128] = "local";
static const struct rpk_package *projecting_package;
static char projection_source[256];
static int fail(char *e, unsigned n, const char *s) {
  if (n)
    snprintf(e, n, "%s", s);
  return -1;
}
static int mkdir_mode(const char *p, mode_t mode) {
  int created = mkdir(p, 0700);
  if (created && errno != EEXIST) return -1;
  int fd = open(p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat st;
  if (fd < 0) return -1;
  int rc = fstat(fd, &st) || st.st_uid ||
           (!created && (fchmod(fd, mode) || fsync(fd)));
  close(fd);
  return rc ? -1 : 0;
}
static int mkdir_ok(const char *p) {
  return mkdir_mode(p, 0755);
}
static int public_generation(const char *path) {
  int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat st;
  if (fd < 0) return -1;
  int rc = fstat(fd, &st) || st.st_uid || fchmod(fd, 0755) || fsync(fd);
  close(fd);
  return rc ? -1 : 0;
}
static int read_text(const char *p, char *b, size_t n) {
  int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  struct stat st;
  if (fd < 0)
    return -1;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 ||
      (uint64_t)st.st_size >= n) {
    close(fd);
    return -1;
  }
  size_t used = 0;
  while (used < (size_t)st.st_size) {
    ssize_t z = read(fd, b + used, (size_t)st.st_size - used);
    if (z < 0 && errno == EINTR)
      continue;
    if (z <= 0) {
      close(fd);
      return -1;
    }
    used += (size_t)z;
  }
  close(fd);
  b[used] = 0;
  return (int)used;
}
static int write_file(const char *p, const char *b, size_t n, mode_t mode) {
  int fd = open(p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
  if (fd < 0)
    return -1;
  size_t done = 0;
  int rc = -1;
  if (fchmod(fd, mode & 0777)) goto out;
  while (done < n) {
    ssize_t z = write(fd, b + done, n - done);
    if (z < 0 && errno == EINTR)
      continue;
    if (z <= 0)
      goto out;
    done += (size_t)z;
  }
  rc = fsync(fd);
out:
  if (close(fd))
    rc = -1;
  return rc;
}
static int sync_dir(const char *p) {
  int fd = open(p, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0)
    return -1;
  int rc = fsync(fd);
  close(fd);
  return rc;
}
/* Files and every containing directory must reach storage before publication.
 * FTW_PHYS never follows package symlinks into mutable configuration or /etc.
 */
static int sync_tree_entry(const char *path, const struct stat *st, int type,
                            struct FTW *walk) {
  (void)st; (void)walk;
  if (type == FTW_SL) return 0;
  if (type == FTW_DP) return sync_dir(path);
  if (type != FTW_F) return -1;
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return -1;
  int result = fsync(fd);
  close(fd);
  return result;
}
static int sync_tree(const char *path) {
  return nftw(path, sync_tree_entry, 16, FTW_DEPTH | FTW_PHYS);
}
/* Volatile publication prevents unverified persistent packages supplying the UI
 * during the interval before boot-services revalidates their signatures/MTREE.
 */
static int publish_ui_generation(void) {
  char generation[128], body[132];
  ssize_t length = readlink(ROOT "/current", generation, sizeof(generation)-1);
  if (length < 0) return errno == ENOENT ? 0 : -1;
  generation[length] = 0;
  if (strncmp(generation,"generations/",12) || strlen(generation+12)!=64) return -1;
  for (const char *p=generation+12;*p;p++)
    if (!strchr("0123456789abcdef",*p)) return -1;
  if (mkdir("/run/xpkg",0755) && errno != EEXIST) return -1;
  int dir = open("/run/xpkg",O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat st;
  if (dir < 0) return -1;
  if (fstat(dir,&st) || st.st_uid || (st.st_mode & 0022) || fchmod(dir,0755)) {close(dir);return -1;}
  unlinkat(dir,".ui-generation-new",0);
  int fd = openat(dir,".ui-generation-new",O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,0600);
  if (fd < 0) {close(dir);return -1;}
  int n = snprintf(body,sizeof(body),"%s\n",generation);
  ssize_t wrote = write(fd,body,(size_t)n);
  int result = wrote != n || fchmod(fd,0644) || fsync(fd);
  if (close(fd)) result = 1;
  if (!result && (renameat(dir,".ui-generation-new",dir,"ui-generation") || fsync(dir))) result = 1;
  if (result) unlinkat(dir,".ui-generation-new",0);
  close(dir);
  return result ? -1 : 0;
}
static int remove_cb(const char *p, const struct stat *s, int type,
                     struct FTW *f) {
  (void)s;
  (void)type;
  (void)f;
  return remove(p);
}
static void remove_tree(const char *p) {
  (void)nftw(p, remove_cb, 16, FTW_DEPTH | FTW_PHYS);
}
static int hexid(const char *s) {
  if (strlen(s) != 64)
    return 0;
  for (; *s; s++)
    if (!strchr("0123456789abcdef", *s))
      return 0;
  return 1;
}
static int workspace(char *e, unsigned n) {
  if (rpk_prepare_ram(e, n))
    return -1;
  for (const char *const *p =
           (const char *const[]){ROOT "/store", ROOT "/generations",
                                 ROOT "/cache", NULL};
       *p; p++)
    if (mkdir_ok(*p))
      return fail(e, n, "cannot prepare RAM package directories");
  return 0;
}
static void collect_unreferenced(void) {
  char current[128] = "", previous[128] = "";
  ssize_t a = readlink(ROOT "/current", current, sizeof current - 1);
  ssize_t b = readlink(ROOT "/previous", previous, sizeof previous - 1);
  if (a > 0)
    current[a] = 0;
  if (b > 0)
    previous[b] = 0;
  DIR *d = opendir(ROOT "/generations");
  struct dirent *entry;
  if (d) {
    while ((entry = readdir(d))) {
      if (entry->d_name[0] == '.' && strncmp(entry->d_name, ".incoming-", 10))
        continue;
      char relative[128], path[512];
      snprintf(relative, sizeof relative, "generations/%.80s", entry->d_name);
      if (!strcmp(relative, current) || !strcmp(relative, previous))
        continue;
      snprintf(path, sizeof path, ROOT "/generations/%.255s", entry->d_name);
      remove_tree(path);
    }
    closedir(d);
  }
  char referenced[2 * RPK_MAX_METADATA + 2] = "";
  size_t used = 0;
  for (unsigned i = 0; i < 2; i++) {
    const char *ref = i ? previous : current;
    if (!*ref)
      continue;
    char path[512], text[RPK_MAX_METADATA + 1];
    snprintf(path, sizeof path, ROOT "/%s/manifest", ref);
    int z = read_text(path, text, sizeof text);
    if (z < 0)
      return;
    if (used + (size_t)z >= sizeof referenced)
      return;
    memcpy(referenced + used, text, (size_t)z);
    used += (size_t)z;
    referenced[used] = 0;
  }
  d = opendir(ROOT "/store");
  if (d) {
    while ((entry = readdir(d))) {
      if (!hexid(entry->d_name) && strncmp(entry->d_name, ".incoming-", 10))
        continue;
      if (hexid(entry->d_name) && strstr(referenced, entry->d_name))
        continue;
      char path[512];
      snprintf(path, sizeof path, ROOT "/store/%.255s", entry->d_name);
      remove_tree(path);
    }
    closedir(d);
  }
}
/* Trust/firmware authorization serializes with package writers without
 * deleting package material. Only package mutation owns garbage collection. */
static int lock_writer_mode(char *e, unsigned n, int collect) {
  if (workspace(e, n))
    return -1;
  int fd = open(ROOT "/lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0 || flock(fd, LOCK_EX | LOCK_NB)) {
    if (fd >= 0)
      close(fd);
    return fail(e, n, "package transaction busy");
  }
  if (collect)
    collect_unreferenced();
  return fd;
}
static int lock_writer(char *e, unsigned n) {
  return lock_writer_mode(e, n, 1);
}
static int load_trust_locked(struct rpk_trust *trust, char *e, unsigned n) {
  struct rpk_security_paths security;
  if (rpk_security_prepare(ROOT, &security, e, n)) return -1;
  char key[128], old[128], digest[65];
  char authorization_path[256] = "/etc/rpk/authorization",
       signature_path[256] = "/etc/rpk/authorization.sig";
  char selected[128];
  ssize_t selected_length =
      readlink(security.current, selected, sizeof selected - 1);
  if (selected_length < 0 && errno != ENOENT)
    return fail(e, n, "active trust projection unreadable");
  if (selected_length > 0) {
    selected[selected_length] = 0;
    if (strncmp(selected, "trust/", 6) || !hexid(selected + 6))
      return fail(e, n, "invalid active trust projection");
    snprintf(authorization_path, sizeof authorization_path,
             "%s/%.70s/authorization", security.root, selected);
    snprintf(signature_path, sizeof signature_path,
             "%s/%.70s/authorization.sig", security.root, selected);
  }
  uint64_t size, seq = 0, previous = 0;
  if (read_text("/etc/rpk/root.pub", key, sizeof key) < 0)
    return fail(e, n, "RPK root public key is not provisioned");
  key[strcspn(key, "\r\n")] = 0;
  if (rpk_sha256_file(authorization_path, digest, &size, e, n))
    return -1;
  int accepted_length = read_text(security.accepted, old, sizeof old);
  if (accepted_length < 0 && errno != ENOENT)
    return fail(e, n, "trust sequence state unreadable");
  if (accepted_length >= 0) {
    char known[65], extra;
    if (sscanf(old, "%llu %64s %c", (unsigned long long *)&seq, known, &extra) != 2 ||
        !seq || !hexid(known))
      return fail(e, n, "invalid trust sequence state");
    previous = seq;
    if (!strcmp(known, digest) && seq)
      previous = seq - 1;
  }
  if (rpk_trust_load(key, authorization_path, signature_path, previous,
                     rpk_trusted_time(), trust, e, n))
    return -1;
  char state[128];
  int length = snprintf(state, sizeof state, "%llu %s\n",
                        (unsigned long long)trust->sequence, digest);
  unlink(security.temporary);
  if (write_file(security.temporary, state, (size_t)length, 0600) ||
      rename(security.temporary, security.accepted) || sync_dir(security.root))
    return fail(e, n, "cannot commit RAM trust sequence");
  return 0;
}
static int generation(char out[256], char *e, unsigned n) {
  char link[128];
  ssize_t z = readlink(ROOT "/current", link, sizeof(link) - 1);
  if (z < 0 && errno == ENOENT) {
    out[0] = 0;
    return 0;
  }
  if (z <= 0)
    return fail(e, n, "invalid active generation");
  link[z] = 0;
  if (strncmp(link, "generations/", 12) || !hexid(link + 12))
    return fail(e, n, "invalid generation target");
  snprintf(out, 256, ROOT "/%s", link);
  return 0;
}
static int package_load(const char *id, struct rpk_package *p, char *e,
                        unsigned n) {
  char path[512], text[RPK_MAX_METADATA + 1];
  if (!hexid(id))
    return fail(e, n, "invalid immutable store identity");
  snprintf(path, sizeof path, ROOT "/store/%s/.PKGINFO", id);
  int len = read_text(path, text, sizeof text);
  if (len < 0 || rpk_pkginfo_parse(text, (size_t)len, p, e, n))
    return -1;
  strcpy(p->pkgid, id);
  return 0;
}
static int verify_generation(const char *gen, const char *manifest, char *e,
                             unsigned n) {
  char path[512], hash[65];
  uint64_t size;
  snprintf(path, sizeof path, "%s/manifest", gen);
  const char *id = strrchr(gen, '/');
  if (!id || rpk_sha256_file(path, hash, &size, e, n) || strcmp(hash, id + 1))
    return fail(e, n, "generation manifest identity mismatch");
  snprintf(path, sizeof path, "%s/services", gen);
  DIR *d = opendir(path);
  if (!d)
    return fail(e, n, "generation services missing");
  unsigned count = 0;
  struct dirent *de;
  int rc = -1;
  while ((de = readdir(d))) {
    if (de->d_name[0] == '.')
      continue;
    char file[1024], record[512];
    snprintf(file, sizeof file, "%s/%.255s", path, de->d_name);
    if (rpk_sha256_file(file, hash, &size, e, n))
      goto done;
    snprintf(record, sizeof record, "# service %s %.255s\n", hash, de->d_name);
    if (!strstr(manifest, record)) {
      fail(e, n, "unverified generation service");
      goto done;
    }
    count++;
  }
  unsigned expected = 0;
  const char *cursor = manifest;
  while ((cursor = strstr(cursor, "\n# service "))) {
    expected++;
    cursor++;
  }
  if (count != expected) {
    fail(e, n, "generation service count mismatch");
    goto done;
  }
  rc = 0;
done:
  closedir(d);
  return rc;
}
int rpk_installed_load(struct rpk_installed *items, unsigned *count, char *e,
                       unsigned n) {
  char gen[256], path[512], text[RPK_MAX_METADATA + 1];
  *count = 0;
  if (generation(gen, e, n))
    return -1;
  if (!*gen)
    return 0;
  snprintf(path, sizeof path, "%s/manifest", gen);
  if (read_text(path, text, sizeof text) < 0)
    return fail(e, n, "cannot read active manifest");
  if (verify_generation(gen, text, e, n))
    return -1;
  char *save, *line = strtok_r(text, "\n", &save);
  if (!line || strcmp(line, "RPK-GENERATION-1"))
    return fail(e, n, "invalid generation manifest");
  while ((line = strtok_r(NULL, "\n", &save))) {
    if (line[0] == '#')
      continue;
    char id[65], extra;
    int reason;
    if (*count == RPK_INSTALLED_MAX ||
        sscanf(line, "%64s %d %c", id, &reason, &extra) != 2 ||
        (reason != 0 && reason != 1))
      return fail(e, n, "invalid manifest package entry");
    if (package_load(id, &items[*count].package, e, n))
      return -1;
    for (unsigned i = 0; i < *count; i++)
      if (!strcmp(items[i].package.name, items[*count].package.name))
        return fail(e, n, "duplicate installed package");
    items[(*count)++].explicit_install = reason;
  }
  return 0;
}
static int abi_check(const struct rpk_package *p, char *e, unsigned n) {
  char text[1024];
  if (read_text("/etc/rpk/abi", text, sizeof text) < 0)
    return fail(e, n, "running firmware ABI unavailable");
  char arch[32], isa[32], endian[16], floating[32], libc[64], loader[128],
      os[64];
  if (sscanf(text, "%31s %31s %15s %31s %63s %127s %63s", arch, isa, endian,
             floating, libc, loader, os) != 7)
    return fail(e, n, "invalid firmware ABI declaration");
  if (strcmp(p->arch, arch) || strcmp(p->isa, isa) ||
      strcmp(p->endian, endian) || strcmp(p->float_abi, floating) ||
      strcmp(p->libc, libc) || strcmp(p->loader, loader) ||
      rpk_version_compare(os, p->os_abi_min) < 0 ||
      rpk_version_compare(os, p->os_abi_max) > 0)
    return fail(e, n, "package ABI incompatible with running firmware");
  if (*p->kernel || *p->module_abi)
    return fail(e, n, "kernel modules require persistent installation");
  return 0;
}
static int verify_store(const struct rpk_package *p, char *e, unsigned n) {
  char root[256], path[512], mtree[RPK_MAX_METADATA + 1];
  if (abi_check(p, e, n))
    return -1;
  snprintf(root, sizeof root, ROOT "/store/%s", p->pkgid);
  snprintf(path, sizeof path, "%s/.MTREE", root);
  int len = read_text(path, mtree, sizeof mtree);
  if (len < 0)
    return fail(e, n, "missing immutable package MTREE");
  if (rpk_mtree_verify(root, mtree, (size_t)len, e, n))
    return -1;
  return rpk_elf_validate_tree(root, e, n);
}
static int copy_bounded(const char *src, const char *dst, char *e, unsigned n) {
  int in = open(src, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK), out = -1,
      rc = -1;
  struct stat st;
  if (in < 0 || fstat(in, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      (uint64_t)st.st_size > RPK_MAX_ARCHIVE_BYTES)
    goto done;
  struct statvfs fs;
  if (statvfs(ROOT, &fs) ||
      (uint64_t)fs.f_bavail * fs.f_frsize <
          (uint64_t)st.st_size + 1024 * 1024 ||
      rpk_memory_available() <
          (uint64_t)st.st_size + 16 * 1024 * 1024) {
    fail(e, n, "insufficient RAM workspace or free memory headroom");
    goto done;
  }
  out = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (out < 0)
    goto done;
  char b[32768];
  uint64_t total = 0;
  for (;;) {
    ssize_t z = read(in, b, sizeof b);
    if (z < 0 && errno == EINTR)
      continue;
    if (z < 0)
      goto done;
    if (!z)
      break;
    total += (uint64_t)z;
    if (total > RPK_MAX_ARCHIVE_BYTES)
      goto done;
    size_t offset = 0;
    while (offset < (size_t)z) {
      ssize_t w = write(out, b + offset, (size_t)z - offset);
      if (w < 0 && errno == EINTR)
        continue;
      if (w <= 0)
        goto done;
      offset += (size_t)w;
    }
  }
  if (total != (uint64_t)st.st_size || fsync(out))
    goto done;
  rc = 0;
done:
  if (in >= 0)
    close(in);
  if (out >= 0)
    close(out);
  if (rc && !*e)
    fail(e, n, "cannot stage bounded RAM archive");
  return rc;
}
static int import_package(const char *source, const struct rpk_trust *trust,
                          struct rpk_package *p, char *e, unsigned n) {
  char cached[512], sig[512], id[65], incoming[512], final[512];
  uint64_t bytes;
  snprintf(cached, sizeof cached, ROOT "/cache/package-%ld", (long)getpid());
  unlink(cached);
  if (copy_bounded(source, cached, e, n))
    return -1;
  if (snprintf(sig, sizeof sig, "%s.sig", source) >= (int)sizeof sig ||
      rpk_verify_local(trust, cached, sig, e, n) ||
      rpk_sha256_file(cached, id, &bytes, e, n)) {
    unlink(cached);
    return -1;
  }
  snprintf(final, sizeof final, ROOT "/store/%s", id);
  struct stat st;
  if (!lstat(final, &st)) {
    unlink(cached);
    if (!S_ISDIR(st.st_mode))
      return fail(e, n, "invalid immutable object");
    if (package_load(id, p, e, n))
      return -1;
    return verify_store(p, e, n);
  }
  snprintf(incoming, sizeof incoming, ROOT "/store/.incoming-%ld",
           (long)getpid());
  remove_tree(incoming);
  if (mkdir(incoming, 0700)) {
    unlink(cached);
    return fail(e, n, "cannot create private incoming object");
  }
  struct rpk_archive_summary summary;
  if (rpk_check_archive(cached, &summary, e, n)) {
    unlink(cached);
    remove_tree(incoming);
    return -1;
  }
  struct statvfs available;
  uint64_t needed = summary.payload_bytes + (uint64_t)summary.files * 4096u +
                    2u * RPK_MAX_METADATA;
  if (statvfs(ROOT, &available) ||
      (uint64_t)available.f_bavail * available.f_frsize < needed ||
      rpk_memory_available() <
          needed + 16u * 1024u * 1024u) {
    unlink(cached);
    remove_tree(incoming);
    return fail(e, n, "insufficient RAM for expanded package and metadata");
  }
  int rc = rpk_extract_archive(cached, incoming, &summary, e, n);
  unlink(cached);
  if (rc) {
    remove_tree(incoming);
    return -1;
  }
  char path[768], text[RPK_MAX_METADATA + 1];
  snprintf(path, sizeof path, "%s/.PKGINFO", incoming);
  int len = read_text(path, text, sizeof text);
  if (len < 0 || rpk_pkginfo_parse(text, (size_t)len, p, e, n) ||
      abi_check(p, e, n))
    goto bad;
  strcpy(p->pkgid, id);
  if (p->installed_bytes != summary.payload_bytes ||
      p->file_count !=
          summary.files - (unsigned)__builtin_popcount(summary.metadata)) {
    fail(e, n, "declared file count or installed size mismatch");
    goto bad;
  }
  snprintf(path, sizeof path, "%s/.MTREE", incoming);
  len = read_text(path, text, sizeof text);
  if (len < 0 || rpk_mtree_verify(incoming, text, (size_t)len, e, n) ||
      rpk_elf_validate_tree(incoming, e, n))
    goto bad;
  if (chmod(incoming, 0755) || sync_tree(incoming) || rename(incoming, final) ||
      sync_dir(ROOT "/store"))
    goto bad;
  return 0;
bad:
  remove_tree(incoming);
  if (!*e)
    fail(e, n, "cannot finalize immutable RAM package");
  return -1;
}
static int project_tree(const char *src, const char *dst, char *e, unsigned n) {
  struct stat source_stat;
  if (lstat(src, &source_stat) || !S_ISDIR(source_stat.st_mode))
    return fail(e, n, "projection source is not a real directory");
  DIR *d = opendir(src);
  if (!d) {
    if (errno == ENOENT)
      return 0;
    return fail(e, n, "cannot read package projection");
  }
  int rc = -1;
  struct dirent *entry;
  while ((entry = readdir(d))) {
    if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
      continue;
    char from[1024], to[1024];
    if (snprintf(from, sizeof from, "%s/%s", src, entry->d_name) >=
            (int)sizeof from ||
        snprintf(to, sizeof to, "%s/%s", dst, entry->d_name) >= (int)sizeof to)
      goto done;
    struct stat st;
    if (lstat(from, &st))
      goto done;
    if (S_ISDIR(st.st_mode)) {
      if (mkdir_mode(to, st.st_mode & 0777) || project_tree(from, to, e, n))
        goto done;
    } else {
      char config_target[1024];
      const char *relative = from + strlen(projection_source) + 1;
      char payload[1024];
      snprintf(payload, sizeof payload, "usr/local/%s", relative);
      int config = rpk_config_target(projecting_package, payload, config_target,
                                     sizeof config_target);
      if (config < 0) {
        fail(e, n, "invalid configuration projection");
        goto done;
      }
      const char *target = config ? config_target : from;
      if (symlink(target, to)) {
        fail(e, n, "conflicting package ownership in generation");
        goto done;
      }
      if (config) {
        for (const char *const *suffix =
                 (const char *const[]){".pacnew", ".pacsave", NULL};
             *suffix; suffix++) {
          char adjacent[1100], mutable[1100];
          snprintf(adjacent, sizeof adjacent, "%s%s", to, *suffix);
          snprintf(mutable, sizeof mutable, "%s%s", target, *suffix);
          if (symlink(mutable, adjacent)) {
            fail(e, n, "configuration backup ownership conflict");
            goto done;
          }
        }
      }
    }
  }
  rc = 0;
done:
  closedir(d);
  return rc;
}
static int activate(const struct rpk_plan *plan, int preview, char *e,
                    unsigned n) {
  if (plan->count > RPK_INSTALLED_MAX)
    return fail(e, n, "installed package count limit");
  for (size_t i = 0; i < plan->count; i++) {
    if (verify_store(plan->packages[i], e, n))
      return -1;
    printf("%s %s [%s]\n", plan->packages[i]->name, plan->packages[i]->version,
           plan->explicit_install[i] ? "explicit" : "dependency");
  }
  if (preview)
    return 0;
  fputs(":: Activating package generation...\n", stderr);
  char temp[512];
  snprintf(temp, sizeof temp, ROOT "/generations/.incoming-%ld",
           (long)getpid());
  remove_tree(temp);
  char tree[768], manifest[768];
  if (mkdir(temp, 0700))
    return fail(e, n, "generation staging failed");
  snprintf(tree, sizeof tree, "%s/tree", temp);
  snprintf(manifest, sizeof manifest, "%s/manifest", temp);
  if (mkdir_ok(tree))
    goto bad;
  char body[RPK_MAX_METADATA + 1];
  int header_length = snprintf(
      body, sizeof body, "RPK-GENERATION-1\n# source=%s\n", generation_source);
  size_t used = (size_t)header_length;
  for (size_t i = 0; i < plan->count; i++) {
    char source[256];
    snprintf(source, sizeof source, ROOT "/store/%s/usr/local",
             plan->packages[i]->pkgid);
    char store_root[256];
    snprintf(store_root, sizeof store_root, ROOT "/store/%s",
             plan->packages[i]->pkgid);
    if (rpk_config_prepare(plan->packages[i], store_root, e, n))
      goto bad;
    projecting_package = plan->packages[i];
    snprintf(projection_source, sizeof projection_source, "%s", source);
    if (project_tree(source, tree, e, n))
      goto bad;
    int z = snprintf(body + used, sizeof(body) - used, "%s %u\n",
                     plan->packages[i]->pkgid, plan->explicit_install[i]);
    if (z < 0 || (size_t)z >= sizeof(body) - used)
      goto bad;
    used += (size_t)z;
    const struct rpk_package *package = plan->packages[i];
    z = snprintf(body + used, sizeof body - used,
                 "# package %s %s %s %s %s %s %s %s %s\n", package->name,
                 package->version, package->arch, package->isa, package->endian,
                 package->float_abi, package->libc, package->loader,
                 package->os_abi_min);
    if (z < 0 || (size_t)z >= sizeof body - used) {
      fail(e, n, "generation manifest byte limit");
      goto bad;
    }
    used += (size_t)z;
    char mtree_path[512], mtree[RPK_MAX_METADATA + 1];
    snprintf(mtree_path, sizeof mtree_path, "%s/.MTREE", store_root);
    if (read_text(mtree_path, mtree, sizeof mtree) < 0)
      goto bad;
    char *save, *line = strtok_r(mtree, "\n", &save);
    while ((line = strtok_r(NULL, "\n", &save))) {
      z = snprintf(body + used, sizeof body - used, "# file %s %s\n",
                   package->pkgid, line);
      if (z < 0 || (size_t)z >= sizeof body - used) {
        fail(e, n, "generation ownership manifest limit");
        goto bad;
      }
      used += (size_t)z;
    }
  }
  char services[768], declarations[1024];
  snprintf(services, sizeof services, "%s/services", temp);
  if (mkdir_ok(services))
    goto bad;
  for (size_t i = 0; i < plan->count; i++) {
    snprintf(declarations, sizeof declarations,
             ROOT "/store/%s/usr/local/share/rpk/services",
             plan->packages[i]->pkgid);
    DIR *d = opendir(declarations);
    if (!d) {
      if (errno == ENOENT)
        continue;
      goto bad;
    }
    struct dirent *de;
    while ((de = readdir(d))) {
      if (de->d_name[0] == '.')
        continue;
      char src[1280], dest[1024], text[32769];
      snprintf(src, sizeof src, "%s/%s", declarations, de->d_name);
      snprintf(dest, sizeof dest, "%s/%s", services, de->d_name);
      int z = read_text(src, text, sizeof text);
      if (z < 0 || write_file(dest, text, (size_t)z, 0644)) {
        closedir(d);
        goto bad;
      }
      char service_hash[65];
      uint64_t service_size;
      if (rpk_sha256_file(dest, service_hash, &service_size, e, n)) {
        closedir(d);
        goto bad;
      }
      int record = snprintf(body + used, sizeof body - used,
                            "# service %s %s\n", service_hash, de->d_name);
      if (record < 0 || (size_t)record >= sizeof body - used) {
        closedir(d);
        fail(e, n, "service manifest byte limit");
        goto bad;
      }
      used += (size_t)record;
    }
    closedir(d);
  }
  if (rpk_services_validate(temp, e, n) ||
      write_file(manifest, body, used, 0644) || sync_tree(temp))
    goto bad;
  char id[65], final[256];
  uint64_t bytes;
  if (rpk_sha256_file(manifest, id, &bytes, e, n))
    goto bad;
  snprintf(final, sizeof final, ROOT "/generations/%s", id);
  struct stat st;
  if (!lstat(final, &st))
    remove_tree(temp);
  else if (public_generation(temp) || rename(temp, final))
    goto bad;
  if (sync_dir(ROOT "/generations"))
    return fail(e, n, "generation sync failed");
  if (verify_generation(final, body, e, n) || public_generation(final))
    return -1;
  char old[128];
  ssize_t z = readlink(ROOT "/current", old, sizeof(old) - 1);
  if (z > 0) {
    old[z] = 0;
    unlink(ROOT "/.previous-new");
    if (symlink(old, ROOT "/.previous-new") ||
        rename(ROOT "/.previous-new", ROOT "/previous"))
      return fail(e, n, "cannot retain previous generation");
  }
  char target[128];
  snprintf(target, sizeof target, "generations/%s", id);
  unlink(ROOT "/.current-new");
  if (symlink(target, ROOT "/.current-new") ||
      rename(ROOT "/.current-new", ROOT "/current") || sync_dir(ROOT))
    return fail(e, n, "atomic activation failed");
  for (const char *const *p =
           (const char *const[]){"bin", "sbin", "lib", "share", NULL};
       *p; p++) {
    char path[128], link[128];
    snprintf(path, sizeof path, ROOT "/%s", *p);
    snprintf(link, sizeof link, "current/tree/%s", *p);
    struct stat st;
    if (lstat(path, &st) && errno == ENOENT && symlink(link, path))
      return fail(e, n, "cannot activate command projection");
  }
  if (rpk_services_start(final, e, n)) {
    unlink(ROOT "/.current-new");
    if (z > 0 && !symlink(old, ROOT "/.current-new")) {
      if (!rename(ROOT "/.current-new", ROOT "/current")) {
        char previous[256], recovery_error[256] = "";
        snprintf(previous, sizeof previous, ROOT "/%s", old);
        (void)rpk_services_start(previous, recovery_error,
                                 sizeof recovery_error);
      }
    } else if (z < 0) {
      unlink(ROOT "/current");
      char stop_error[256] = "";
      (void)rpk_services_stop_all(stop_error, sizeof stop_error);
    }
    return -1;
  }
  return publish_ui_generation();
bad:
  remove_tree(temp);
  if (!*e)
    fail(e, n, "generation preparation failed");
  return -1;
}
int rpk_transaction_install(const char *const *paths, unsigned count,
                            int preview, char *e, unsigned n) {
  int lock = lock_writer(e, n);
  if (lock < 0)
    return -1;
  int rc = -1;
  struct rpk_installed *installed =
      calloc(RPK_INSTALLED_MAX, sizeof *installed);
  struct rpk_package *repo = calloc(RPK_PLAN_MAX, sizeof *repo);
  struct rpk_plan_installed *old = calloc(RPK_INSTALLED_MAX, sizeof *old);
  struct rpk_trust trust;
  struct rpk_plan plan;
  unsigned total = 0;
  const char *requests[RPK_PLAN_MAX];
  if (!installed || !repo || !old || !count || count > RPK_INSTALLED_MAX)
    goto out;
  if (rpk_load_trust(&trust, e, n) ||
      rpk_installed_load(installed, &total, e, n))
    goto out;
  for (unsigned i = 0; i < total; i++) {
    repo[i] = installed[i].package;
    old[i] = (struct rpk_plan_installed){&installed[i].package,
                                         installed[i].explicit_install};
  }
  fprintf(stderr, ":: Verifying and preparing %u package%s...\n", count, count == 1 ? "" : "s");
  unsigned candidates = total;
  for (unsigned i = 0; i < count; i++) {
    struct rpk_package p;
    if (import_package(paths[i], &trust, &p, e, n))
      goto out;
    unsigned j;
    for (j = 0; j < candidates; j++)
      if (!strcmp(repo[j].name, p.name))
        break;
    if (j == RPK_PLAN_MAX) {
      fail(e, n, "candidate package limit");
      goto out;
    }
    repo[j] = p;
    if (j == candidates)
      candidates++;
    requests[i] = repo[j].name;
  }
  fputs(":: Resolving dependencies and checking conflicts...\n", stderr);
  if (rpk_plan_build(repo, candidates, old, total, requests, count,
                     RPK_PLAN_INSTALL, &plan, e, n))
    goto out;
  snprintf(generation_source, sizeof generation_source, "local");
  rc = activate(&plan, preview, e, n);
out:
  free(installed);
  free(repo);
  free(old);
  close(lock);
  if (rc && !*e)
    fail(e, n, "RAM installation failed");
  return rc;
}
int rpk_transaction_remove(const char *const *names, unsigned count,
                           int recursive, int preview, char *e, unsigned n) {
  (void)recursive;
  int lock = lock_writer(e, n);
  if (lock < 0)
    return -1;
  int rc = -1;
  unsigned total = 0;
  struct rpk_installed *items = calloc(RPK_INSTALLED_MAX, sizeof *items);
  struct rpk_plan_installed *old = calloc(RPK_INSTALLED_MAX, sizeof *old);
  struct rpk_package *repo = calloc(RPK_INSTALLED_MAX, sizeof *repo);
  struct rpk_plan plan;
  if (!items || !old || !repo || rpk_installed_load(items, &total, e, n))
    goto out;
  for (unsigned i = 0; i < total; i++) {
    repo[i] = items[i].package;
    old[i] = (struct rpk_plan_installed){&items[i].package,
                                         items[i].explicit_install};
  }
  if (rpk_plan_build(repo, total, old, total, names, count,
                     RPK_PLAN_REMOVE_RECURSIVE, &plan, e, n))
    goto out;
  if (!preview)
    for (unsigned i = 0; i < total; i++) {
      int retained = 0;
      for (size_t j = 0; j < plan.count; j++)
        if (!strcmp(plan.packages[j]->name, items[i].package.name))
          retained = 1;
      if (!retained && rpk_config_removed(&items[i].package, e, n))
        goto out;
    }
  rc = activate(&plan, preview, e, n);
out:
  free(items);
  free(old);
  free(repo);
  close(lock);
  return rc;
}
int rpk_boot_services(char *e, unsigned n) {
  char gen[256];
  if (generation(gen, e, n))
    return -1;
  if (!*gen)
    return 0;
  struct rpk_installed *p = calloc(RPK_INSTALLED_MAX, sizeof *p);
  if (!p)
    return -1;
  unsigned count;
  int rc = rpk_installed_load(p, &count, e, n);
  for (unsigned i = 0; !rc && i < count; i++)
    rc = verify_store(&p[i].package, e, n);
  if (!rc)
    rc = rpk_services_start(gen, e, n);
  if (!rc) rc = publish_ui_generation();
  free(p);
  return rc;
}
int rpk_transaction_rollback(char *e, unsigned n) {
  int lock = lock_writer(e, n);
  if (lock < 0)
    return -1;
  char old[128], current[128];
  ssize_t z = readlink(ROOT "/previous", old, sizeof old - 1),
          w = readlink(ROOT "/current", current, sizeof current - 1);
  int rc = -1;
  if (z <= 0 || w <= 0)
    goto done;
  old[z] = 0;
  current[w] = 0;
  if (strncmp(old, "generations/", 12) || !hexid(old + 12))
    goto done;
  /* Validate the candidate through a temporary manifest reader before
   * activation. */
  char path[256], manifest[512], text[RPK_MAX_METADATA + 1];
  snprintf(path, sizeof path, ROOT "/%s", old);
  snprintf(manifest, sizeof manifest, "%s/manifest", path);
  if (read_text(manifest, text, sizeof text) < 0)
    goto done;
  if (verify_generation(path, text, e, n))
    goto done;
  char *save, *line = strtok_r(text, "\n", &save);
  if (!line || strcmp(line, "RPK-GENERATION-1"))
    goto done;
  while ((line = strtok_r(NULL, "\n", &save))) {
    if (line[0] == '#')
      continue;
    char id[65];
    int reason;
    struct rpk_package p;
    if (sscanf(line, "%64s %d", id, &reason) != 2 ||
        package_load(id, &p, e, n) || verify_store(&p, e, n))
      goto done;
  }
  if (rpk_services_validate(path, e, n))
    goto done;
  unlink(ROOT "/.current-new");
  if (symlink(old, ROOT "/.current-new") ||
      rename(ROOT "/.current-new", ROOT "/current") || sync_dir(ROOT))
    goto done;
  unlink(ROOT "/previous");
  if (symlink(current, ROOT "/previous"))
    goto done;
  rc = rpk_services_start(path, e, n);
  if (!rc) rc = publish_ui_generation();
done:
  close(lock);
  if (rc && !*e)
    fail(e, n, "no valid compatible rollback generation");
  return rc;
}
int rpk_query(int argc, char **argv, char *e, unsigned n) {
  struct rpk_installed *items = calloc(RPK_INSTALLED_MAX, sizeof *items);
  unsigned count;
  int rc = -1;
  if (!items)
    return -1;
  if (rpk_installed_load(items, &count, e, n))
    goto out;
  if (argc == 1) {
    for (unsigned i = 0; i < count; i++)
      printf("%s %s\n", items[i].package.name, items[i].package.version);
    rc = 0;
    goto out;
  }
  if (argc != 2)
    goto out;
  for (unsigned i = 0; i < count; i++) {
    struct rpk_package *p = &items[i].package;
    if (!strcmp(argv[0], "-Qo")) {
      char path[1024];
      const char *suffix = NULL;
      if (!strncmp(argv[1], "/usr/local/", 11))
        suffix = argv[1] + 11;
      else if (!strncmp(argv[1], ROOT "/", 9))
        suffix = argv[1] + 9;
      if (!suffix || strstr(suffix, ".."))
        continue;
      snprintf(path, sizeof path, ROOT "/store/%s/usr/local/%s", p->pkgid,
               suffix);
      struct stat st;
      if (!lstat(path, &st)) {
        printf("%s is owned by %s %s\n", argv[1], p->name, p->version);
        rc = 0;
        goto out;
      }
    } else if (!strcmp(p->name, argv[1])) {
      if (!strcmp(argv[0], "-Qi")) {
        printf("Name: %s\nVersion: %s\nDescription: %s\nReason: %s\n", p->name,
               p->version, p->description,
               items[i].explicit_install ? "explicit" : "dependency");
        rc = 0;
      } else if (!strcmp(argv[0], "-Qk")) {
        rc = verify_store(p, e, n);
        if (!rc)
          printf("%s: integrity passed\n", p->name);
      }
      goto out;
    }
  }
out:
  free(items);
  if (rc && !*e)
    fail(e, n, "package or file is not installed");
  return rc;
}
int rpk_transaction_sync(const char *const *paths, unsigned count,
                         const char *const *requests, unsigned nrequests,
                         int upgrade, int preview,
                         const struct rpk_snapshot *expected, char *e,
                         unsigned n) {
  int lock = lock_writer(e, n);
  if (lock < 0)
    return -1;
  int rc = -1;
  struct rpk_installed *installed =
      calloc(RPK_INSTALLED_MAX, sizeof *installed);
  struct rpk_package *repo = calloc(RPK_PLAN_MAX, sizeof *repo);
  struct rpk_plan_installed *old = calloc(RPK_INSTALLED_MAX, sizeof *old);
  struct rpk_trust trust;
  struct rpk_plan plan;
  unsigned total = 0;
  if (!installed || !repo || !old || count > RPK_INSTALLED_MAX || !count)
    goto out;
  if (rpk_load_trust(&trust, e, n) ||
      rpk_installed_load(installed, &total, e, n))
    goto out;
  for (unsigned i = 0; i < total; i++)
    old[i] = (struct rpk_plan_installed){&installed[i].package,
                                         installed[i].explicit_install};
  if (!expected || expected->count != count)
    goto out;
  fprintf(stderr, ":: Verifying and preparing %u package%s...\n", count, count == 1 ? "" : "s");
  for (unsigned i = 0; i < count; i++) {
    if (import_package(paths[i], &trust, &repo[i], e, n))
      goto out;
    if (strcmp(repo[i].name, expected->entries[i].name) ||
        strcmp(repo[i].version, expected->entries[i].version) ||
        strcmp(repo[i].pkgid, expected->entries[i].sha256)) {
      fail(e, n, "archive metadata disagrees with signed snapshot");
      goto out;
    }
  }
  fputs(":: Resolving dependencies and checking conflicts...\n", stderr);
  if (rpk_plan_build(repo, count, old, total, requests, nrequests,
                     upgrade ? RPK_PLAN_UPGRADE : RPK_PLAN_INSTALL, &plan, e,
                     n))
    goto out;
  snprintf(generation_source, sizeof generation_source, "repository:%llu",
           (unsigned long long)expected->sequence);
  rc = activate(&plan, preview, e, n);
out:
  free(installed);
  free(repo);
  free(old);
  close(lock);
  if (rc && !*e)
    fail(e, n, "coherent repository transaction failed");
  return rc;
}

int rpk_load_trust(struct rpk_trust *trust, char *e, unsigned n) {
  struct rpk_security_paths security;
  if (rpk_security_prepare(ROOT, &security, e, n)) return -1;
  if (workspace(e, n))
    return -1;
  int fd =
      open(security.lock, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0 || flock(fd, LOCK_EX)) {
    if (fd >= 0)
      close(fd);
    return fail(e, n, "trust state lock failed");
  }
  int rc = load_trust_locked(trust, e, n);
  close(fd);
  return rc;
}
int rpk_run_service(const char *manifest, char *e, unsigned n) {
  char gen[256], prefix[320];
  if (generation(gen, e, n) || !*gen)
    return fail(e, n, "no active package services");
  snprintf(prefix, sizeof prefix, "%s/services/", gen);
  if (strncmp(manifest, prefix, strlen(prefix)) ||
      strchr(manifest + strlen(prefix), '/'))
    return fail(e, n, "service declaration is outside active generation");
  struct rpk_installed *items = calloc(RPK_INSTALLED_MAX, sizeof *items);
  if (!items)
    return -1;
  unsigned count;
  int rc = rpk_installed_load(items, &count, e, n);
  for (unsigned i = 0; !rc && i < count; i++)
    rc = verify_store(&items[i].package, e, n);
  free(items);
  if (rc || rpk_services_validate(gen, e, n))
    return -1;
  return rpk_service_exec(manifest, e, n);
}

uint64_t rpk_trusted_time(void) {
  struct timex tx = {0};
  if (adjtimex(&tx) < 0 || (tx.status & STA_UNSYNC))
    return 0;
  time_t now = time(NULL);
  return now > 1577836800 ? (uint64_t)now : 0;
}

int rpk_trust_update(const char *authorization, const char *signature, char *e,
                     unsigned n) {
  struct rpk_security_paths security;
  if (rpk_security_prepare(ROOT, &security, e, n)) return -1;
  int writer = lock_writer_mode(e, n, 0);
  if (writer < 0)
    return -1;
  int lock = open(security.lock, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW,
                  0600),
      rc = -1;
  char pending[256] = "";
  if (lock < 0 || flock(lock, LOCK_EX))
    goto done;
  char key[128], old[128], body[RPK_MAX_METADATA + 1], sig[1024], hash[65];
  uint64_t bytes;
  unsigned long long sequence = 0;
  char known[65] = "";
  int length = read_text(authorization, body, sizeof body),
      sig_length = read_text(signature, sig, sizeof sig);
  if (length < 0 || sig_length < 0 ||
      read_text("/etc/rpk/root.pub", key, sizeof key) < 0)
    goto done;
  key[strcspn(key, "\r\n")] = 0;
  if (mkdir_ok(security.generations))
    goto done;
  snprintf(pending, sizeof pending, "%s/.incoming-%ld", security.generations,
           (long)getpid());
  remove_tree(pending);
  if (mkdir(pending, 0700))
    goto done;
  char prepared[512], prepared_sig[512];
  snprintf(prepared, sizeof prepared, "%s/authorization", pending);
  snprintf(prepared_sig, sizeof prepared_sig, "%s/authorization.sig", pending);
  if (write_file(prepared, body, (size_t)length, 0644) ||
      write_file(prepared_sig, sig, (size_t)sig_length, 0644) ||
      rpk_sha256_file(prepared, hash, &bytes, e, n))
    goto done;
  if (read_text(security.accepted, old, sizeof old) > 0 &&
      sscanf(old, "%llu %64s", &sequence, known) != 2)
    goto done;
  uint64_t floor = sequence;
  if (sequence && !strcmp(known, hash))
    floor--;
  struct rpk_trust trust;
  if (rpk_trust_load(key, prepared, prepared_sig, floor, rpk_trusted_time(),
                     &trust, e, n) ||
      sync_dir(pending))
    goto done;
  char directory[256];
  snprintf(directory, sizeof directory, "%s/%s", security.generations, hash);
  struct stat st;
  if (lstat(directory, &st)) {
    if (errno != ENOENT || rename(pending, directory))
      goto done;
    pending[0] = 0;
  } else if (!S_ISDIR(st.st_mode))
    goto done;
  if (sync_dir(security.generations)) goto done;
  char state[128];
  int z = snprintf(state, sizeof state, "%llu %s\n",
                   (unsigned long long)trust.sequence, hash);
  char target[128];
  snprintf(target, sizeof target, "trust/%s", hash);
  unlink(security.current_temporary);
  if (symlink(target, security.current_temporary) ||
      rename(security.current_temporary, security.current) || sync_dir(security.root))
    goto done;
  /* The signed generation carries its own sequence. Publish that atomic
   * tuple before its cached acceptance counter, so a crash cannot strand
   * the old pointer behind a newer counter.
   */
  unlink(security.temporary);
  if (write_file(security.temporary, state, (size_t)z, 0600) ||
      rename(security.temporary, security.accepted) || sync_dir(security.root))
    goto done;
  rc = 0;
done:
  if (*pending)
    remove_tree(pending);
  if (lock >= 0)
    close(lock);
  close(writer);
  if (rc && !*e)
    fail(e, n, "trust authorization update rejected");
  return rc;
}
