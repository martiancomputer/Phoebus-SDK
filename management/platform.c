/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "platform.h"
#include "administration.h"
#include "settings.h"
#include "terminal.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>

/* Every caller supplies its own fixed executable and structured argument list.
 * No shell expansion or executable supplied by an HTTP request is accepted. */
int platform_run(const char *const argv[], const char *input, size_t input_size,
                 char *output, size_t output_size, unsigned timeout_ms) {
  if (!output_size || !argv[0] || (input_size && !input))
    return -1;
  if (mgmt_boot_restore && (!strcmp(argv[0], "/bin/s6-svc") ||
      !strcmp(argv[0], "/bin/s6-svwait"))) {
    output[0] = 0;
    return 0;
  }
  signal(SIGPIPE, SIG_IGN);
#ifdef MGMT_TEST
  if (mgmt_test) {
    (void)argv;
    (void)input;
    (void)input_size;
    (void)timeout_ms;
    output[0] = 0;
    return 0;
  }
#endif
  int in[2] = {-1, -1}, out[2] = {-1, -1};
  if (pipe2(in, O_CLOEXEC | O_NONBLOCK) || pipe2(out, O_CLOEXEC | O_NONBLOCK)) {
    close_fd(&in[0]);
    close_fd(&in[1]);
    close_fd(&out[0]);
    close_fd(&out[1]);
    return -1;
  }
  pid_t parent = getpid(), child = fork();
  if (child == 0) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
      _exit(125);
    int null = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null < 0 || dup2(in[0], 0) < 0 || dup2(out[1], 1) < 0 ||
        dup2(null, 2) < 0)
      _exit(125);
    for (int fd = 3; fd < 128; fd++)
      close(fd);
    (void)fcntl(0, F_SETFL, 0);
    (void)fcntl(1, F_SETFL, 0);
    char *const environment[] = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C",
                                 NULL};
    execve(argv[0], (char *const *)argv, environment);
    _exit(127);
  }
  close_fd(&in[0]);
  close_fd(&out[1]);
  if (child < 0) {
    close_fd(&in[1]);
    close_fd(&out[0]);
    return -1;
  }
  size_t written = 0, received = 0;
  bool overflow = false, exited = false;
  int status = 0;
  uint64_t deadline = boottime_ms() + timeout_ms;
  while (!exited || out[0] >= 0) {
    if (written == input_size)
      close_fd(&in[1]);
    if (boottime_ms() >= deadline)
      break;
    struct pollfd waiters[2] = {{.fd = in[1], .events = POLLOUT},
                                {.fd = out[0], .events = POLLIN}};
    (void)poll(waiters, 2, 25);
    if (in[1] >= 0 && (waiters[0].revents & POLLOUT)) {
      ssize_t n = write(in[1], input + written, input_size - written);
      if (n > 0)
        written += (size_t)n;
      else if (n < 0 && errno != EAGAIN && errno != EINTR)
        close_fd(&in[1]);
    }
    if (out[0] >= 0 && waiters[1].revents) {
      char chunk[2048];
      ssize_t n = read(out[0], chunk, sizeof(chunk));
      if (n > 0) {
        if ((size_t)n > output_size - 1 - received)
          overflow = true;
        else {
          memcpy(output + received, chunk, (size_t)n);
          received += (size_t)n;
        }
      } else if (!n || (errno != EAGAIN && errno != EINTR))
        close_fd(&out[0]);
    }
    if (!exited && waitpid(child, &status, WNOHANG) == child)
      exited = true;
  }
  if (!exited) {
    kill(child, SIGKILL);
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
    }
  }
  close_fd(&in[1]);
  close_fd(&out[0]);
  output[received] = 0;
  bool success =
      exited && !overflow && WIFEXITED(status) && WEXITSTATUS(status) == 0;
  if (!success) {
    const char *name = strrchr(argv[0], '/');
    safe_log("command", name ? name + 1 : argv[0],
             !exited             ? 124u
             : WIFEXITED(status) ? (unsigned)WEXITSTATUS(status)
                                 : 128u + (unsigned)WTERMSIG(status),
             0);
  }
  return success ? (int)received : -1;
}

int platform_service(const char *name, bool enabled) {
  if (mgmt_boot_restore) return 0;
  char path[128], output[128];
  if (!name || !*name || strlen(name) > 64)
    return -1;
  for (const char *p = name; *p; p++)
    if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '-' ||
          *p == '_'))
      return -1;
  snprintf(path, sizeof(path), "/run/service/%s", name);
  const char *const control[] = {"/bin/s6-svc", enabled ? "-u" : "-d", path,
                                 NULL};
  if (platform_run(control, NULL, 0, output, sizeof(output), 1000) < 0)
    return -1;
  if (enabled || mgmt_test)
    return 0;
  const char *const status[] = {"/bin/s6-svstat", "-o", "up", path, NULL};
  uint64_t deadline = boottime_ms() + 2000;
  do {
    if (platform_run(status, NULL, 0, output, sizeof(output), 500) < 0)
      return -1;
    if (!strncmp(output, "false", 5))
      return 0;
    usleep(20000);
  } while (boottime_ms() < deadline);
  return -1;
}

int platform_write(const char *path, const void *data, size_t length,
                   mode_t mode) {
  bool durable_etc = !strncmp(path,"/etc/",5) &&
                     !access("/run/persistent-config-v2",F_OK);
  /* Boot replays hardware state, not obsolete copies of configuration files. */
  if (mgmt_boot_restore && durable_etc) return 0;
  char directory[192];
  if (strlen(path) >= sizeof(directory))
    return -1;
  strcpy(directory, path);
  char *name = strrchr(directory, '/');
  if (!name || !name[1])
    return -1;
  *name++ = 0;
  int fd = fixed_open(directory, O_RDONLY | O_DIRECTORY, 0);
  struct stat st;
  struct statfs fs;
  int result = -1;
  if (fd >= 0 && !fstat(fd, &st) && st.st_uid == (mgmt_test ? geteuid() : 0) &&
      !(st.st_mode & 0022) && !fstatfs(fd, &fs) &&
      (mgmt_test || (unsigned long)fs.f_type == (unsigned long)TMPFS_MAGIC ||
       (unsigned long)fs.f_type == (unsigned long)RAMFS_MAGIC ||
       (durable_etc && (unsigned long)fs.f_type == 0x24051905UL)))
    result = atomic_write(fd, name, data, length, mode);
  close_fd(&fd);
  return result;
}

static char access_ip[64];
const char *access_source(void) { return access_ip; }
unsigned platform_authorize_until(const struct request *r, bool mutation,
                                  char session[65], uint64_t *expiry) {
  if (expiry)
    *expiry = 0;
  const char *const keys[] = {"token", "csrf", "data"};
  char token[65], csrf[65], payload[256], response[1024];
  unsigned char decoded[32];
  if (json_keys(&r->json, r->payload, keys, 3) ||
      json_string(&r->json, json_get(&r->json, r->payload, "token"), token,
                  sizeof(token)) != 64 ||
      json_string(&r->json, json_get(&r->json, r->payload, "csrf"), csrf,
                  sizeof(csrf)) < 0 ||
      hex_decode(token, 32, decoded) ||
      (mutation && hex_decode(csrf, 32, decoded)))
    return 400;
  struct buffer b;
  buffer_init(&b, payload, sizeof(payload));
  buffer_printf(&b, "{\"token\":");
  buffer_string(&b, token);
  if (mutation) {
    buffer_printf(&b, ",\"csrf\":");
    buffer_string(&b, csrf);
  }
  buffer_printf(&b, "}");
  int n = ipc_rpc(AUTH, mutation ? "session.authorize" : "session.validate",
                  payload, response, sizeof(response), 300);
  struct json j;
  uint64_t code = 503;
  if (n > 0 && !json_parse(&j, response, (size_t)n))
    (void)json_uint(&j, json_get(&j, 0, "status"), &code);
  if (code == 200) {
    int result = json_get(&j, 0, "result");
    uint64_t end = 0;
    if (json_uint(&j, json_get(&j, result, "expires_boottime_ms"), &end) ||
        end <= boottime_ms() ||
        end - boottime_ms() > MGMT_SESSION_MAX_SECONDS * 1000u)
      code = 401;
    else {
      access_ip[0]=0;
      if (json_string(&j,json_get(&j,result,"source"),access_ip,sizeof(access_ip))<0)
        access_ip[0]=0;
      strcpy(session, token);
      if (expiry)
        *expiry = end;
    }
  }
  explicit_bzero(token, sizeof(token));
  explicit_bzero(csrf, sizeof(csrf));
  explicit_bzero(payload, sizeof(payload));
  explicit_bzero(response, sizeof(response));
  explicit_bzero(decoded, sizeof(decoded));
  return (unsigned)code;
}

const char *platform_auth_error(unsigned status) {
  switch (status) {
  case 400: return "invalid_auth_request";
  case 401: return "invalid_session";
  case 403: return "csrf_failed";
  case 429: return "authentication_busy";
  default: return "authentication_unavailable";
  }
}

unsigned platform_authorize(const struct request *request, bool mutation,
                            char session[65]) {
  return platform_authorize_until(request, mutation, session, NULL);
}

void platform_request(int fd, enum role role, const struct request *r) {
  if (!strncmp(r->op, "settings.", 9)) {
    settings_request(fd, role, r);
    return;
  }
  bool read = !strcmp(r->op, "tailscale.status") ||
              !strcmp(r->op, "settings.read") ||
              !strcmp(r->op, "settings.status");
  if (role != CONFIG) {
    reply_send(fd, r->id, 403, "forbidden", NULL);
    return;
  }
  char session[65];
  uint64_t expires = 0;
  unsigned code = platform_authorize_until(r, !read, session, &expires);
  if (code != 200) {
    reply_send(fd, r->id, code, platform_auth_error(code), NULL);
    return;
  }
  if (!read && !strncmp(r->op, "tailscale.", 10) &&
      (settings_recovery_required() || settings_busy() || wifi_busy())) {
    explicit_bzero(session, sizeof(session));
    reply_send(fd, r->id, settings_recovery_required() ? 503 : 409,
               settings_recovery_required() ? "configuration_recovery_required"
                                            : "transaction_busy",
               NULL);
    return;
  }
  int params = json_get(&r->json, r->payload, "data");
  char output[MGMT_IPC_MAX-512];
  int result = -1;
  if (!strncmp(r->op, "terminal.", 9)) {
    if (expires > boottime_ms())
      result = terminal_operation(r->op, &r->json, params, session, expires,
                                  output, sizeof(output));
  } else if (!strcmp(r->op, "diagnostic.run")) {
    result = administration_operation(r->op, &r->json, params, output,
                                      sizeof(output));
  } else if (!strncmp(r->op, "tailscale.", 10))
    result =
        tailscale_operation(r->op, &r->json, params, output, sizeof(output));
  if (result < 0)
    reply_send(fd, r->id, 503, "operation_failed", NULL);
  else
    reply_send(fd, r->id, 200, NULL, output);
  explicit_bzero(output, sizeof(output));
  explicit_bzero(session, sizeof(session));
}
