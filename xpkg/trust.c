/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include "trust.h"
#include "rpk.h"
#include "memory.h"
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <unistd.h>
static int fail(char *e, unsigned n, const char *s) {
  if (n)
    snprintf(e, n, "%s", s);
  return -1;
}
static int hex(const char *s, unsigned char *out, size_t n) {
  if (strlen(s) != n * 2)
    return -1;
  for (size_t i = 0; i < n; i++) {
    unsigned x = 0;
    for (unsigned j = 0; j < 2; j++) {
      char c = s[i * 2 + j];
      if (c >= '0' && c <= '9')
        x = x * 16 + (unsigned)(c - '0');
      else if (c >= 'a' && c <= 'f')
        x = x * 16 + (unsigned)(c - 'a' + 10);
      else
        return -1;
    }
    out[i] = (unsigned char)x;
  }
  return 0;
}
static int atom(const char *s) {
  size_t n = strlen(s);
  if (!n)
    return 0;
  for (size_t i = 0; i < n; i++)
    if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z') ||
          (s[i] >= '0' && s[i] <= '9') || s[i] == '_' || s[i] == '-' ||
          s[i] == '.' || s[i] == '+'))
      return 0;
  return strcmp(s, ".") && strcmp(s, "..");
}
static int readfile(const char *path, size_t bound, unsigned char **out,
                    size_t *len) {
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  struct stat st;
  size_t pos = 0;
  unsigned char *b = NULL;
  int rc = -1;
  if (fd < 0)
    return -1;
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
      (uint64_t)st.st_size > bound)
    goto done;
  if (rpk_memory_available() < (uint64_t)st.st_size + 16u * 1024u * 1024u)
    goto done;
  b = malloc((size_t)st.st_size + 64);
  if (!b)
    goto done;
  while (pos < (size_t)st.st_size) {
    ssize_t z = read(fd, b + pos, (size_t)st.st_size - pos);
    if (z < 0 && errno == EINTR)
      continue;
    if (z <= 0)
      goto done;
    pos += (size_t)z;
  }
  unsigned char extra;
  if (read(fd, &extra, 1) != 0)
    goto done;
  b[pos] = 0;
  *out = b;
  *len = pos;
  b = NULL;
  rc = 0;
done:
  free(b);
  close(fd);
  return rc;
}
static int signature(const char *p, char id[33], unsigned char sig[64]) {
  unsigned char *b;
  size_t n;
  char hs[129], extra;
  int rc = -1;
  if (readfile(p, 256, &b, &n))
    return -1;
  if (!memchr(b, 0, n) && b[n - 1] == '\n' &&
      sscanf((char *)b, "RPK-SIG-1 %32s %128s %c", id, hs, &extra) == 2 &&
      atom(id) && !hex(hs, sig, 64)) {
    char canonical[256];
    int z = snprintf(canonical, sizeof canonical, "RPK-SIG-1 %s %s\n", id, hs);
    if (z > 0 && (size_t)z == n && !memcmp(canonical, b, n))
      rc = 0;
  }
  free(b);
  return rc;
}
static int verify(const unsigned char pub[32], const char *domain,
                  unsigned char *body, size_t len,
                  const unsigned char sig[64]) {
  size_t dl = strlen(domain);
  unsigned char *msg = body;
  EVP_PKEY *key = NULL;
  EVP_MD_CTX *ctx = NULL;
  int rc = -1;
  memmove(msg + dl, body, len);
  memcpy(msg, domain, dl);
  key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, 32);
  ctx = EVP_MD_CTX_new();
  if (key && ctx && EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, key) == 1 &&
      EVP_DigestVerify(ctx, sig, 64, msg, dl + len) == 1)
    rc = 0;
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(key);
  memmove(body, body + dl, len);
  body[len] = 0;
  return rc;
}
static const unsigned char *signer(const struct rpk_trust *t, const char *id,
                                   const char *role) {
  for (unsigned i = 0; i < t->count; i++)
    if (!strcmp(t->keys[i].id, id) && !strcmp(t->keys[i].role, role) &&
        !t->keys[i].revoked)
      return t->keys[i].public_key;
  return NULL;
}
static int numline(char *line, const char *key, uint64_t *out) {
  size_t n = strlen(key);
  char *end;
  if (strncmp(line, key, n) || line[n] != ' ' || line[n + 1] < '0' ||
      line[n + 1] > '9')
    return -1;
  errno = 0;
  *out = strtoull(line + n + 1, &end, 10);
  return errno || *end ? -1 : 0;
}
static int header(unsigned char *b, size_t n, const char *magic, uint64_t old,
                  uint64_t now, uint64_t *seq, uint64_t *expires, char **save) {
  if (memchr(b, 0, n) || b[n - 1] != '\n')
    return -1;
  char *s = strtok_r((char *)b, "\n", save);
  if (!s || strcmp(s, magic))
    return -1;
  s = strtok_r(NULL, "\n", save);
  if (!s || numline(s, "sequence", seq) || *seq <= old)
    return -1;
  s = strtok_r(NULL, "\n", save);
  return !s || numline(s, "expires", expires) || !*expires ||
                 (now && now >= *expires)
             ? -1
             : 0;
}
int rpk_trust_load(const char *root, const char *path, const char *sp,
                   uint64_t old, uint64_t now, struct rpk_trust *t, char *e,
                   unsigned en) {
  unsigned char pub[32], sig[64], *b = NULL;
  size_t n;
  char id[33], *save;
  struct rpk_trust tmp = {0};
  int rc = -1;
  if (hex(root, pub, 32) || signature(sp, id, sig) || strcmp(id, "root") ||
      readfile(path, RPK_MAX_METADATA, &b, &n))
    goto out;
  if (verify(pub, "RPK-AUTH-v1\n", b, n, sig) ||
      header(b, n, "RPK-AUTH-1", old, now, &tmp.sequence, &tmp.expires, &save))
    goto out;
  for (char *s = strtok_r(NULL, "\n", &save); s;
       s = strtok_r(NULL, "\n", &save)) {
    char ph[65], state[8], extra;
    struct rpk_signer *k;
    if (tmp.count == RPK_MAX_KEYS)
      goto out;
    k = &tmp.keys[tmp.count];
    if (sscanf(s, "key %32s %15s %64s %7s %c", k->id, k->role, ph, state,
               &extra) != 4 ||
        !atom(k->id) || hex(ph, k->public_key, 32) ||
        (strcmp(k->role, "repository") && strcmp(k->role, "package") &&
         strcmp(k->role, "firmware")) ||
        (strcmp(state, "active") && strcmp(state, "revoked")))
      goto out;
    for (unsigned j = 0; j < tmp.count; j++)
      if (!strcmp(tmp.keys[j].id, k->id))
        goto out;
    k->revoked = !strcmp(state, "revoked");
    tmp.count++;
  }
  if (!tmp.count)
    goto out;
  *t = tmp;
  rc = 0;
out:
  free(b);
  return rc ? fail(e, en, "root authorization invalid, expired, or rolled back")
            : 0;
}
static int verify_file(const struct rpk_trust *t, const char *p, const char *sp,
                     char *e, unsigned en, const char *role, const char *domain, size_t maximum) {
  unsigned char sig[64], *b = NULL;
  char id[33];
  size_t n;
  const unsigned char *key;
  int rc = -1;
  if (signature(sp, id, sig) || (key = signer(t, id, role)) == NULL ||
      readfile(p, maximum, &b, &n))
    goto out;
  rc = verify(key, domain, b, n, sig);
out:
  free(b);
  return rc ? fail(e, en, "signature invalid or signer unauthorized")
            : 0;
}
int rpk_verify_local(const struct rpk_trust *trust, const char *path,
                     const char *signature, char *error, unsigned size) {
  int result = verify_file(trust,path,signature,error,size,"package",
                           "RPK-PACKAGE-v1\n",RPK_MAX_ARCHIVE_BYTES);
  return result ? fail(error,size,"package signature invalid or signer unauthorized") : 0;
}
int rpk_verify_layout_manifest(const struct rpk_trust *trust, const char *path,
                               const char *signature, char *error, unsigned size) {
  return verify_file(trust,path,signature,error,size,"firmware",
                     "XPKG-LAYOUT-v1\n",RPK_MAX_METADATA);
}
int rpk_verify_firmware_bytes(const struct rpk_trust *t, const void *body, size_t length,
                              const void *signature_bytes, size_t sig_length,
                              char *e, unsigned en) {
 unsigned char sig[64], copy[RPK_MAX_METADATA + 64];
 char detached[257],id[33],hs[129],extra,canonical[257];
 if (!body || !length || length > RPK_MAX_METADATA || !signature_bytes ||
     !sig_length || sig_length > 256 || memchr(signature_bytes,0,sig_length))
  return fail(e,en,"invalid firmware signature framing");
 memcpy(detached,signature_bytes,sig_length);detached[sig_length]=0;
 if (sscanf(detached,"RPK-SIG-1 %32s %128s %c",id,hs,&extra)!=2 ||
     !atom(id) || hex(hs,sig,64)) return fail(e,en,"invalid firmware signature");
 int count=snprintf(canonical,sizeof canonical,"RPK-SIG-1 %s %s\n",id,hs);
 const unsigned char *key=signer(t,id,"firmware");
 if(count<0 || (size_t)count!=sig_length || memcmp(canonical,detached,sig_length) || !key)
  return fail(e,en,"firmware signer unauthorized");
 memcpy(copy,body,length);
 return verify(key,"RPK-FIRMWARE-v1\n",copy,length,sig) ?
  fail(e,en,"firmware signature invalid") : 0;
}
int rpk_verify_firmware_manifest(const struct rpk_trust *trust, const char *path,
                                const char *signature, char *error, unsigned size) {
  int result = verify_file(trust,path,signature,error,size,"firmware",
                           "RPK-FIRMWARE-v1\n",RPK_MAX_METADATA);
  return result ? fail(error,size,"firmware signature invalid or signer unauthorized") : 0;
}
int rpk_snapshot_load(const struct rpk_trust *t, const char *p, const char *sp,
                      uint64_t old, uint64_t now, struct rpk_snapshot *o,
                      char *e, unsigned en) {
  unsigned char sig[64], *b = NULL, digest[32];
  char id[33], *save;
  size_t n;
  const unsigned char *key;
  struct rpk_snapshot *tmp = calloc(1, sizeof *tmp);
  int rc = -1;
  if (!tmp || signature(sp, id, sig) ||
      (key = signer(t, id, "repository")) == NULL ||
      readfile(p, RPK_MAX_METADATA, &b, &n))
    goto out;
  if (verify(key, "RPK-SNAPSHOT-v1\n", b, n, sig) ||
      header(b, n, "RPK-SNAPSHOT-1", old, now, &tmp->sequence, &tmp->expires,
             &save))
    goto out;
  for (char *s = strtok_r(NULL, "\n", &save); s;
       s = strtok_r(NULL, "\n", &save)) {
    char size[32], extra, *end;
    struct rpk_snapshot_entry *x;
    if (tmp->count == RPK_MAX_SNAPSHOT_PACKAGES)
      goto out;
    x = &tmp->entries[tmp->count];
    if (sscanf(s, "package %63s %63s %64s %31s %127s %c", x->name, x->version,
               x->sha256, size, x->filename, &extra) != 5 ||
        !atom(x->name) || !atom(x->version) || !atom(x->filename) ||
        hex(x->sha256, digest, 32) || size[0] < '0' || size[0] > '9')
      goto out;
    errno = 0;
    x->size = strtoull(size, &end, 10);
    if (errno || *end || !x->size || x->size > RPK_MAX_ARCHIVE_BYTES ||
        (tmp->count && strcmp(tmp->entries[tmp->count - 1].name, x->name) >= 0))
      goto out;
    tmp->count++;
  }
  *o = *tmp;
  rc = 0;
out:
  free(tmp);
  free(b);
  return rc ? fail(e, en,
                   "snapshot invalid, unauthorized, expired, or rolled back")
            : 0;
}
