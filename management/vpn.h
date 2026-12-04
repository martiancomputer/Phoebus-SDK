/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MGMT_VPN_H
#define MGMT_VPN_H
#include "settings.h"
extern const struct settings_adapter vpn_adapters[];
extern const size_t vpn_adapters_count;
int wg_allowed_prefixes(const char *interface, char *output, size_t capacity);
int wg_profile_dns(const char *interface, char *output, size_t capacity);
int wg_profile_address(const char *interface, char *output, size_t capacity);
bool wg_profile_enabled(const char *interface);
int vpn_boot_restore(void);
#endif
