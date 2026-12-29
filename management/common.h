/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MGMT_COMMON_H
#define MGMT_COMMON_H
#include "mgmt-limits.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#define RUNTIME "/run/router-mgmt"
#define EXECUTABLE "/usr/libexec/management-runtime"
#define WORKER_EXEC "/usr/libexec/kdf-worker"
#ifndef MGMT_BSP_REV
#define MGMT_BSP_REV "unversioned"
#endif
#ifndef MGMT_SDK_REV
#define MGMT_SDK_REV "unversioned"
#endif
#ifndef MGMT_SOURCE_DIGEST
#define MGMT_SOURCE_DIGEST "unversioned"
#endif
enum role {
  SUPERVISOR,
  WEB,
  AUTH,
  STATS,
  CONFIG,
  ROLES,
  ADMIN = 10,
  UNAUTHORIZED = 99
};
extern const char *const role_names[ROLES];
extern char mgmt_prefix[256];
extern char mgmt_executable[512], worker_executable[512];
extern bool mgmt_test;
extern bool mgmt_boot_restore;
extern int mgmt_notify_fd;
struct json_token {
  int start, end, next, count;
  char type;
};
struct json {
  const char *s;
  size_t len;
  int count;
  struct json_token t[MGMT_JSON_TOKENS];
};
struct buffer {
  char *s;
  size_t used, capacity, growth_limit;
  bool failed;
};
struct request {
  struct json json;
  char id[49], op[49];
  int payload;
};
struct ipc_client {
  int fd;
  enum role role;
  uid_t uid;
  pid_t pid;
  uint64_t deadline, generation;
};
struct credential {
  unsigned char salt[16], hash[32];
};
struct worker_input {
  uint32_t magic, version, generate, length;
  unsigned char password[MGMT_PASSWORD_MAX], salt[16], expected[32];
};
struct worker_output {
  uint32_t magic, ok;
  unsigned char hash[32];
};
int json_parse(struct json *, const char *, size_t);
int json_get(const struct json *, int, const char *);
int json_keys(const struct json *, int, const char *const *, size_t);
int json_string(const struct json *, int, char *, size_t);
int json_uint(const struct json *, int, uint64_t *);
void buffer_init(struct buffer *, char *, size_t);
void buffer_printf(struct buffer *, const char *, ...)
    __attribute__((format(printf, 2, 3)));
void buffer_string(struct buffer *, const char *);
uint64_t boottime_ms(void);
int random_bytes(void *, size_t);
void hex_encode(const unsigned char *, size_t, char *);
int hex_decode(const char *, size_t, unsigned char *);
bool secure_equal(const void *, const void *, size_t);
void path_name(char *, size_t, const char *);
int fixed_open(const char *, int, mode_t);
void close_fd(int *);
int atomic_write(int, const char *, const void *, size_t, mode_t);
int full_write(int, const void *, size_t);
uid_t role_uid(enum role);
enum role identify_peer(int);
int ipc_selftest(void);
int ipc_listen(enum role);
int ipc_connect(enum role);
int ipc_request(char *, size_t, const char *, const char *, const char *);
int request_parse(struct request *, const char *, size_t);
int ipc_response(char *, size_t, const char *, unsigned, const char *,
                 const char *);
int ipc_rpc(enum role, const char *, const char *, char *, size_t, unsigned);
int ipc_recv(int, char *, size_t);
int reply_send(int, const char *, unsigned, const char *, const char *);
int peer_accept(int, struct ipc_client *, unsigned);
void activity(unsigned, unsigned, pid_t);
int epoll_add(int, int, uint32_t, uint32_t);
int epoll_mod(int, int, uint32_t, uint32_t);
int signal_fd(void);
int timer_fd(unsigned);
int timer_arm(int, uint64_t);
int drop_identity(enum role);
int prepare_runtime(void);
int read_small(const char *, char *, size_t);
void safe_log(const char *, const char *, unsigned, uint64_t);
void safe_log_request(const char *, const char *, const char *, unsigned,
                      uint64_t);
int mgmtd_main(void);
int authd_main(void);
int statsd_main(void);
int configd_main(void);
int webd_main(int, const char *);
int ctl_main(int, char **);
int bench_main(int, char **);
int worker_main(void);
int sample_json(char *, size_t, unsigned);
int inventory_json(char *, size_t);
bool persistent_configuration(void);
int persist_confirmed_settings(void);
int commit_confirmed_settings(const char *marker, const char *id);
int confirmed_settings_match(const char *marker, const char *id);
int wifi_init(void);
void wifi_publish_status(void);
uint64_t wifi_tick(void);
bool wifi_reaped(pid_t, int);
void wifi_shutdown(void);
bool wifi_busy(void);
unsigned confirmation_seconds(void);
#define CONFIRM_POLICY "/etc/phoebus/confirmation-seconds"
void wifi_request(int, enum role, const struct request *);
int ensure_service(enum role);
uint64_t platform_tick(void);
void platform_request(int, enum role, const struct request *);
#endif
