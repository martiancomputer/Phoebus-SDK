/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MGMT_ADMINISTRATION_H
#define MGMT_ADMINISTRATION_H
#include "settings.h"
extern const struct settings_adapter administration_adapters[];
extern const size_t administration_adapters_count;
uint64_t administration_tick(void);
int ipsec_boot_start(void);
int administration_firewall(void);
int administration_operation(const char *operation, const struct json *json,
                             int params, char *output, size_t capacity);
#endif
