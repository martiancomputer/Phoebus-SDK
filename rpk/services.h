/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RPK_SERVICES_H
#define RPK_SERVICES_H
/* Call only after authenticating the complete immutable generation. */
int rpk_services_validate(const char *generation, char *error, unsigned size);
int rpk_services_stop_all(char *,unsigned);
int rpk_services_start(const char *generation, char *error, unsigned size);
int rpk_service_exec(const char *manifest, char *error, unsigned size);
#endif
