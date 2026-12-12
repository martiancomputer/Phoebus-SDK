/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MGMT_NETWORK_H
#define MGMT_NETWORK_H
#include "settings.h"
extern const struct settings_adapter network_adapters[];
extern const size_t network_adapters_count;
int network_sqm_enabled(void);
int network_sqm_restore_mode(int fallback);
int network_sqm_reconcile(void);
int network_sqm_status(char *output, size_t capacity);
int network_wan_uses_dhcp(void);
int network_start_confirmed(void);
int network_forwarding_ready(void);
#endif
