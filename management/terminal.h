/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MGMT_TERMINAL_H
#define MGMT_TERMINAL_H
#include "common.h"
int terminal_operation(const char *operation, const struct json *json,
                       int params, const char *session, uint64_t expires_ms,
                       char *output, size_t capacity);
int terminal_init(void);
uint64_t terminal_tick(void);
int terminal_fd(void);
void terminal_ready(void);
bool terminal_reaped(pid_t pid, int status);
void terminal_shutdown(void);
bool terminal_enabled(void);
#endif
