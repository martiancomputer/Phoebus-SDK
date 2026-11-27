/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_CONFIG_H
#define RPK_CONFIG_H
#include "metadata.h"
/* Must run under transaction writer lock. Only RAM /run/rpk/etc is modified.
 * prepare preserves existing mutable config, writing differing new defaults
 * to .pacnew. target returns 1 for declared backup, 0 for ordinary payload,
 * -1 for invalid/truncated target. Removed copies mutable config to .pacsave
 * and preserves the original so old generations remain usable. */
int rpk_config_prepare(const struct rpk_package *, const char *store_root,
                       char *error, unsigned error_size);
int rpk_config_target(const struct rpk_package *, const char *payload_relative,
                      char *out, unsigned out_size);
int rpk_config_removed(const struct rpk_package *, char *error,
                       unsigned error_size);
#endif
