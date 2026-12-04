/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_TRANSACTION_H
#define RPK_TRANSACTION_H
#include "metadata.h"
#include "trust.h"
uint64_t rpk_trusted_time(void);
#define RPK_INSTALLED_MAX 64
struct rpk_installed { struct rpk_package package; int explicit_install; };
int rpk_installed_load(struct rpk_installed *, unsigned *, char *, unsigned);
int rpk_transaction_sync(const char *const *, unsigned, const char *const *, unsigned, int, int, const struct rpk_snapshot *, char *, unsigned);
int rpk_trust_update(const char *,const char *,char *,unsigned);
int rpk_load_trust(struct rpk_trust *, char *, unsigned);
int rpk_transaction_install(const char *const *, unsigned, int preview, char *, unsigned);
int rpk_transaction_remove(const char *const *, unsigned, int recursive, int preview, char *, unsigned);
int rpk_transaction_rollback(char *, unsigned);
int rpk_query(int argc, char **argv, char *, unsigned);
int rpk_boot_services(char *, unsigned);
#endif
