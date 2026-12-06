/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_TRUST_H
#define RPK_TRUST_H
#include <stdint.h>
#include <stddef.h>
#define RPK_MAX_KEYS 16
#define RPK_MAX_SNAPSHOT_PACKAGES 128
struct rpk_signer {
  char id[33], role[16];
  unsigned char public_key[32];
  int revoked;
};
struct rpk_trust {
  uint64_t sequence, expires;
  unsigned count;
  struct rpk_signer keys[RPK_MAX_KEYS];
};
struct rpk_snapshot_entry {
  char name[64], version[64], sha256[65], filename[128];
  uint64_t size;
};
struct rpk_snapshot {
  uint64_t sequence, expires;
  unsigned count;
  struct rpk_snapshot_entry entries[RPK_MAX_SNAPSHOT_PACKAGES];
};
/* Authorization body: RPK-AUTH-1 LF; sequence N LF; expires N LF;
 * key ID repository|package|firmware PUBLIC_HEX active|revoked LF.
 * Detached signature: RPK-SIG-1 ID HEX_SIGNATURE LF.
 * Root authorization signature uses ID root and domain RPK-AUTH-v1 LF.
 * Other domains: RPK-PACKAGE-v1 LF and RPK-SNAPSHOT-v1 LF.
 * All signatures cover domain followed by the complete unmodified file bytes.
 * Authorization is full replacement; revoked/omitted keys have no authority.
 * Caller persists accepted sequences atomically before exposing results.
 * Equal sequence only allowed for byte-identical previously accepted material;
 * this API rejects equality, caller must reuse its verified in-memory object.
 */
int rpk_trust_load(const char *root_hex, const char *authorization,
                   const char *signature, uint64_t previous_sequence,
                   uint64_t trusted_time, struct rpk_trust *, char *, unsigned);
int rpk_verify_layout_manifest(const struct rpk_trust *, const char *, const char *, char *, unsigned);
int rpk_verify_firmware_bytes(const struct rpk_trust *, const void *, size_t, const void *, size_t, char *, unsigned);
int rpk_verify_firmware_manifest(const struct rpk_trust *, const char *,
                                  const char *, char *, unsigned);
int rpk_verify_local(const struct rpk_trust *, const char *archive,
                     const char *signature, char *, unsigned);
/* Snapshot body: RPK-SNAPSHOT-1 LF; sequence N LF; expires N LF;
 * package NAME VERSION SHA256 SIZE FILENAME LF. Sorted unique names required.
 */
int rpk_snapshot_load(const struct rpk_trust *, const char *path,
                      const char *signature, uint64_t previous_sequence,
                      uint64_t trusted_time, struct rpk_snapshot *, char *,
                      unsigned);
#endif
