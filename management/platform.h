/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MGMT_PLATFORM_H
#define MGMT_PLATFORM_H
#include "common.h"
#include "settings.h"
extern const struct settings_adapter tailscale_adapters[];
extern const size_t tailscale_adapters_count;

int platform_run(const char *const argv[], const char *input, size_t input_size,
                 char *output, size_t output_size, unsigned timeout_ms);
int platform_service(const char *name, bool enabled);
int platform_write(const char *path, const void *data, size_t length,
                   mode_t mode);
unsigned platform_authorize_until(const struct request *request, bool mutation,
                                  char session[65], uint64_t *expiry);
const char *access_source(void);
unsigned platform_authorize(const struct request *request, bool mutation,
                            char session[65]);
void platform_request(int fd, enum role role, const struct request *request);
uint64_t platform_tick(void);
void tailscale_network_event(void);
int tailscale_home_route(char *output, size_t capacity);
int tailscale_advertises_exit(void);
int tailscale_peerapi_endpoint(int family, char *address, size_t capacity);
bool tailscale_exit_matches(const char *ip);
int tailscale_operation(const char *operation, const struct json *json,
                        int params, char *output, size_t output_size);
const char *platform_auth_error(unsigned status);
#endif
