/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MGMT_POLICY_H
#define MGMT_POLICY_H
#include "settings.h"
extern const struct settings_adapter policy_adapters[];
extern const size_t policy_adapter_count;
int policy_reconcile(void);
int policy_refresh_leases(void);
int policy_reconcile_boot(void);
int policy_wan_bound(const char *interface);
int policy_interface_used(const char *interface);
int policy_ipv6_allowed(void);
#endif
