/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MGMT_WIRELESS_H
#define MGMT_WIRELESS_H
#include "settings.h"
extern const struct settings_adapter wireless_adapters[];
extern const size_t wireless_adapter_count;
int wireless_zone_bridge(const char *zone, char *bridge, size_t capacity);
int wireless_zone_network(const char *zone, char *gateway, size_t capacity,
                          unsigned *prefix);
#endif
