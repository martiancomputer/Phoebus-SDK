/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "sync.h"
#include "repository.h"
#include "rpk.h"
#include "transaction.h"
#include "security.h"
#include "trust.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
/* Compile-time path overrides are reserved for isolated host tests. */
#ifndef RPK_SYNC_ROOT
#define RPK_SYNC_ROOT "/run/rpk"
#endif
#ifndef RPK_SYNC_UID
#define RPK_SYNC_UID 0
#endif
#ifndef RPK_REPOSITORY_CONFIG
#define RPK_REPOSITORY_CONFIG "/etc/rpk/repository.conf"
#endif
static int fail(char *e, unsigned n, const char *s) {
  if (n)
    snprintf(e, n, "%s", s);
  return -1;
}
static int put(const char *path, const void *data, size_t len) {
  int fd =
      open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  size_t pos = 0;
  int rc = -1;
  if (fd < 0)
    return -1;
  while (pos < len) {
    ssize_t z = write(fd, (const char *)data + pos, len - pos);
    if (z < 0 && errno == EINTR)
      continue;
    if (z <= 0)
      goto out;
    pos += (size_t)z;
  }
  rc = fsync(fd);
out:
  if (close(fd))
    rc = -1;
  return rc;
}
static int text(const char *path, char *buf, size_t cap) {
  int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
  struct stat st;
  size_t pos = 0;
  if (fd < 0)
    return errno == ENOENT ? 1 : -1;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0 ||
      (uint64_t)st.st_size >= cap) {
    close(fd);
    return -1;
  }
  while (pos < (size_t)st.st_size) {
    ssize_t z = read(fd, buf + pos, (size_t)st.st_size - pos);
    if (z < 0 && errno == EINTR)
      continue;
    if (z <= 0) {
      close(fd);
      return -1;
    }
    pos += (size_t)z;
  }
  close(fd);
  if (memchr(buf, 0, pos))
    return -1;
  buf[pos] = 0;
  return 0;
}
static int download(const char *base, const char *name, const char *path,
                    size_t limit, size_t expected, size_t *used, char *e, unsigned n) {
  char url[2304];
  unsigned char *data = NULL;
  size_t len = 0;
  if (snprintf(url, sizeof url, "%s/%s", base, name) >= (int)sizeof url)
    return fail(e, n, "repository URL too long");
  if (rpk_fetch_memory_progress(url, limit, expected, name, &data, &len, e, n))
    return -1;
  int rc = put(path, data, len);
  free(data);
  if (rc)
    return fail(e, n, "cannot write private RAM download");
  *used += len;
  return 0;
}
/* Only re-use a snapshot after signature, time, sequence and digest checks.
 * This read path never calls the network transport or installs packages. */
int rpk_index_read(struct rpk_snapshot *snapshot,char *e,unsigned n) {
  struct rpk_security_paths security;
  struct rpk_trust trust;
  char state[256], accepted[65], hash[65], extra;
  unsigned long long sequence;
  uint64_t size;
  if (rpk_security_prepare(RPK_SYNC_ROOT,&security,e,n)) return -1;
  if (text(security.snapshot,state,sizeof(state)) ||
      sscanf(state,"%llu %64s %c",&sequence,accepted,&extra)!=2 || !sequence ||
      rpk_sha256_file(RPK_SYNC_ROOT "/catalog",hash,&size,e,n) || strcmp(accepted,hash) ||
      rpk_load_trust(&trust,e,n) ||
      rpk_snapshot_load(&trust,RPK_SYNC_ROOT "/catalog",RPK_SYNC_ROOT "/catalog.sig",
                        sequence-1,rpk_trusted_time(),snapshot,e,n) ||
      snapshot->sequence!=sequence)
    return fail(e,n,"local repository index unavailable or stale");
  return 0;
}

int rpk_sync(int action, const char *const *requests, unsigned nq, int preview,
             char *e, unsigned n) {
  char base[2049], dir[] = RPK_SYNC_ROOT "/cache/.sync-XXXXXX",
                   snapshot_path[512], sig_path[516], digest[65], state[256],
                   old[256];
  char paths[RPK_INSTALLED_MAX][512], signatures[RPK_INSTALLED_MAX][516];
  const char *archives[RPK_INSTALLED_MAX];
  struct rpk_snapshot *snapshot = NULL;
  struct rpk_trust trust;
  uint64_t size, previous = 0;
  size_t used = 0;
  int lock = -1, rc = -1, have_dir = 0;
  unsigned fetched = 0;
  if (action < RPK_SYNC_SEARCH || action > RPK_SYNC_UPGRADE ||
      nq > RPK_INSTALLED_MAX)
    return fail(e, n, "invalid repository operation");
  for (unsigned i = 0; i < nq; i++)
    if (!requests || !requests[i] || strlen(requests[i]) >= 128)
      return fail(e, n, "invalid repository request");
  if (rpk_prepare_ram(e, n))
    return -1;
  struct rpk_security_paths security;
  if (rpk_security_prepare(RPK_SYNC_ROOT, &security, e, n)) return -1;
  struct stat st;
  if (mkdir(RPK_SYNC_ROOT "/cache", 0700) && errno != EEXIST)
    return fail(e, n, "cannot prepare RAM cache");
  if (lstat(RPK_SYNC_ROOT "/cache", &st) || !S_ISDIR(st.st_mode) ||
      st.st_uid != RPK_SYNC_UID || (st.st_mode & 0022))
    return fail(e, n, "unsafe RAM cache");
  lock = open(RPK_SYNC_ROOT "/sync.lock",
              O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB)) {
    if (lock >= 0)
      close(lock);
    return fail(e, n, "repository operation busy");
  }
  int config_status = text(RPK_SYNC_ROOT "/repository.conf", base, sizeof base);
  if (config_status == 1)
    config_status = text(RPK_REPOSITORY_CONFIG, base, sizeof base);
  if (config_status) {
    fail(e, n, "repository URL is not provisioned");
    goto out;
  }
  base[strcspn(base, "\r\n")] = 0;
  size_t bl = strlen(base);
  while (bl && base[bl - 1] == '/')
    base[--bl] = 0;
  if (!bl || strchr(base, '?') || strchr(base, '#')) {
    fail(e, n, "invalid repository base URL");
    goto out;
  }
  if (rpk_load_trust(&trust, e, n))
    goto out;
  if (!mkdtemp(dir)) {
    fail(e, n, "cannot create private RAM download directory");
    goto out;
  }
  have_dir = 1;
  snprintf(snapshot_path, sizeof snapshot_path, "%s/snapshot", dir);
  snprintf(sig_path, sizeof sig_path, "%s/snapshot.sig", dir);
  fputs(":: Synchronizing package databases...\n", stderr);
  if (download(base, "snapshot", snapshot_path, RPK_MAX_METADATA, 0, &used, e,
               n) ||
      download(base, "snapshot.sig", sig_path, 256, 0, &used, e, n) ||
      rpk_sha256_file(snapshot_path, digest, &size, e, n))
    goto out;
  int state_status = text(security.snapshot, old, sizeof old);
  if (state_status < 0) {
    fail(e, n, "unreadable accepted snapshot state");
    goto out;
  }
  if (state_status == 0) {
    unsigned long long seq;
    char known[65], extra;
    if (sscanf(old, "%llu %64s %c", &seq, known, &extra) != 2 ||
        seq == 0 || strlen(known) != 64 ||
        strspn(known, "0123456789abcdef") != 64) {
      fail(e, n, "invalid accepted snapshot state");
      goto out;
    }
    previous = (uint64_t)seq;
    if (seq && !strcmp(digest, known))
      previous--;
  }
  snapshot = calloc(1, sizeof *snapshot);
  if (!snapshot) {
    fail(e, n, "insufficient snapshot memory");
    goto out;
  }
  if (rpk_snapshot_load(&trust, snapshot_path, sig_path, previous,
                        rpk_trusted_time(), snapshot, e, n))
    goto out;
  int len = snprintf(state, sizeof state, "%llu %s\n",
                     (unsigned long long)snapshot->sequence, digest);
  /* An unchanged sync needs no new NAND writes. A missing or damaged
   * local pair can still be repaired by repeating the same signed sync. */
  if (state_status || strcmp(state,old)) {
    char newstate[512];
    snprintf(newstate, sizeof newstate, "%s/.snapshot-new", security.root);
    if (unlink(newstate) && errno != ENOENT) goto out;
    if (put(newstate, state, (size_t)len) ||
        rename(newstate, security.snapshot)) {
      fail(e, n, "cannot commit accepted snapshot counter");
      goto out;
    }
    int state_dir =
        open(security.root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (state_dir < 0) {
      fail(e, n, "cannot sync accepted snapshot directory");
      goto out;
    }
    int state_sync = fsync(state_dir);
    close(state_dir);
    if (state_sync) {
      fail(e, n, "cannot sync accepted snapshot directory");
      goto out;
    }
  }
  char prior[65], prior_sig[256], current_sig[256];
  if (rpk_sha256_file(RPK_SYNC_ROOT "/catalog",prior,&size,NULL,0) ||
      strcmp(prior,digest) ||
      text(RPK_SYNC_ROOT "/catalog.sig",prior_sig,sizeof(prior_sig)) ||
      text(sig_path,current_sig,sizeof(current_sig)) || strcmp(prior_sig,current_sig)) {
    int index_dir=open(RPK_SYNC_ROOT,O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(index_dir<0 || rename(sig_path,RPK_SYNC_ROOT "/catalog.sig") ||
       rename(snapshot_path,RPK_SYNC_ROOT "/catalog") || fsync(index_dir)){
      if(index_dir>=0)close(index_dir);
      fail(e,n,"cannot publish local package index");
      goto out;
    }
    close(index_dir);
  }
  if (action == RPK_SYNC_REFRESH) {
    printf("accepted repository snapshot %llu (%u packages)\n",
           (unsigned long long)snapshot->sequence, snapshot->count);
    rc = 0;
    goto out;
  }
  if (action == RPK_SYNC_SEARCH) {
    for (unsigned i = 0; i < snapshot->count; i++) {
      int match = !nq;
      for (unsigned j = 0; j < nq; j++)
        if (strstr(snapshot->entries[i].name, requests[j]))
          match = 1;
      if (match)
        printf("%s %s\n", snapshot->entries[i].name,
               snapshot->entries[i].version);
    }
    rc = 0;
    goto out;
  }
  if (snapshot->count > RPK_INSTALLED_MAX) {
    fail(e, n, "repository exceeds bounded RAM transaction package count");
    goto out;
  }
  for (unsigned i = 0; i < snapshot->count; i++) {
    struct rpk_snapshot_entry *x = &snapshot->entries[i];
    char signature_name[132], got[65];
    uint64_t got_size;
    if (x->size > RPK_TMPFS_BYTES - used ||
        RPK_TMPFS_BYTES - used - x->size < 256) {
      fail(e, n, "repository transaction exceeds RAM cache byte budget");
      goto out;
    }
    snprintf(paths[i], sizeof paths[i], "%s/package-%u", dir, i);
    snprintf(signatures[i], sizeof signatures[i], "%s.sig", paths[i]);
    snprintf(signature_name, sizeof signature_name, "%s.sig", x->filename);
    archives[i] = paths[i];
    fetched = i + 1;
    if (download(base, x->filename, paths[i], (size_t)x->size, (size_t)x->size, &used, e, n) ||
        rpk_sha256_file(paths[i], got, &got_size, e, n))
      goto out;
    if (got_size != x->size || strcmp(got, x->sha256)) {
      fail(e, n,
           "package differs from authenticated repository digest or size");
      goto out;
    }
    if (download(base, signature_name, signatures[i], 256, 0, &used, e, n) ||
        rpk_verify_local(&trust, paths[i], signatures[i], e, n))
      goto out;
  }
  rc =
      rpk_transaction_sync(archives, snapshot->count, requests, nq,
                           action == RPK_SYNC_UPGRADE, preview, snapshot, e, n);
out:
  for (unsigned i = 0; i < fetched; i++) {
    unlink(paths[i]);
    unlink(signatures[i]);
  }
  if (have_dir) {
    unlink(snapshot_path);
    unlink(sig_path);
    char p[512];
    snprintf(p, sizeof p, "%s/.snapshot-new", security.root);
    unlink(p);
    rmdir(dir);
  }
  free(snapshot);
  if (lock >= 0)
    close(lock);
  return rc;
}
