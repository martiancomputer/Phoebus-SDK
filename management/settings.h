/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MGMT_SETTINGS_H
#define MGMT_SETTINGS_H
#include "common.h"

#define SETTINGS_FILE_MAX 32768
#define SETTINGS_RESULT_MAX 8192

/* prepare validates the complete operation and writes private snapshots and
 * candidate files. It must not mutate live state. apply installs the prepared
 * candidate, or restores snapshots when rollback is true. */
struct settings_adapter {
  const char *component;
  bool policy_sensitive;
  int (*read)(const char *target, char *output, size_t capacity);
  int (*prepare)(const struct json *json, int params, const char *target,
                 const char *transaction_dir);
  int (*apply)(const char *target, const char *transaction_dir, bool rollback);
  /* Optional refinement for operations that only store inactive metadata. */
  bool (*changes_forwarding)(const struct json *json, int params,
                             const char *target);
};

int settings_register_adapters(const struct settings_adapter *adapters,
                               size_t count);
int settings_init(void);
int settings_boot_prepare_radios(void);
int settings_boot_restore(bool radios_prepared);
int settings_boot_restore_uplink(void);
uint64_t settings_tick(void);
bool settings_reaped(pid_t pid, int status);
void settings_shutdown(void);
void settings_configd_died(void);
bool settings_busy(void);
bool settings_recovery_required(void);
void settings_request(int fd, enum role role, const struct request *request);

/* Paths below are fixed by a native adapter, never supplied by the browser.
 * All writes verify private ownership and RAM filesystem backing. Names are
 * restricted to a single safe filename inside transaction_dir. */
int settings_read_file(const char *path, char *output, size_t capacity);
int settings_put(const char *transaction_dir, const char *name,
                 const void *data, size_t length, mode_t mode);
int settings_get(const char *transaction_dir, const char *name, char *output,
                 size_t capacity);
int settings_snapshot_file(const char *transaction_dir, const char *name,
                           const char *path);
int settings_restore_file(const char *transaction_dir, const char *name,
                          const char *path);
int settings_install(const char *transaction_dir, const char *name,
                     const char *path, mode_t mode);
int settings_offload_quiesce(void);
int settings_offload_current(void);
int settings_offload_restore(int mode);

/* Strict reusable validators for flat form values. */
int settings_string(const struct json *json, int object, const char *key,
                    char *output, size_t capacity, bool required);
int settings_boolean(const struct json *json, int object, const char *key,
                     bool *output);
int settings_integer(const struct json *json, int object, const char *key,
                     unsigned minimum, unsigned maximum, unsigned *output);
bool settings_ipv4(const char *text);
bool settings_ipv6(const char *text);
bool settings_cidr(const char *text, int family);
bool settings_hostname(const char *text);
bool settings_mac(const char *text);
bool settings_enum(const char *value, const char *const *choices, size_t count);
int settings_copy_json(const struct json *json, int token, char *output,
                       size_t capacity);
#endif
