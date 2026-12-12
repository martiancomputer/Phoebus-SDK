/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef CONFIG_STORE_H
#define CONFIG_STORE_H
/* root is "/" in production. Test builds use an isolated filesystem root. */
int config_store_begin(const char *root);
int config_store_end(const char *root);
int config_store_save(const char *root);
int config_store_restore(const char *root);
int config_store_matches(const char *root, const char *relative, const char *value);
#endif
