/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "terminal.h"
#include "settings.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <openssl/evp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define TERMINAL_UID 2104
#define TERMINAL_HOME "/run/router-terminal"
#define TERMINAL_QUEUE 4096
static int master = -1;
static pid_t child;
static char owner[65];
static uint64_t expiry, next_auth;
static unsigned char queued[TERMINAL_QUEUE];
static size_t queued_size;
static bool overflow;

bool terminal_enabled(void) {
  char config[128];
  struct json json;
  bool enabled = false;
  if (settings_read_file(RUNTIME "/mgmtd/administration/terminal.json", config,
                         sizeof(config)) < 0 ||
      json_parse(&json, config, strlen(config)) ||
      settings_boolean(&json, 0, "enabled", &enabled))
    return false;
  return enabled;
}
static void kill_descendants(void) {
  if (!mgmt_test) {
    int fd = fixed_open("/sys/fs/cgroup/management-terminal/cgroup.kill",
                        O_WRONLY, 0);
    if (fd >= 0) {
      int result = full_write(fd, "1\n", 2);
      close_fd(&fd);
      if (!result)
        return;
    }
  }
  /* The shell can create sessions. The dedicated UID also catches descendants
   * that double-fork or detach from the original PTY process group. */
  if (mgmt_test) {
    if (child > 0) {
      kill(-child, SIGKILL);
      kill(child, SIGKILL);
    }
    return;
  }
  DIR *directory = opendir("/proc");
  if (!directory)
    return;
  struct dirent *entry;
  while ((entry = readdir(directory))) {
    char *end;
    long pid = strtol(entry->d_name, &end, 10);
    if (*end || pid < 2)
      continue;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%ld", pid);
    struct stat st;
    if (!stat(path, &st) && st.st_uid == TERMINAL_UID)
      (void)kill((pid_t)pid, SIGKILL);
  }
  closedir(directory);
}
int terminal_init(void) {
  kill_descendants();
  return 0;
}
void terminal_shutdown(void) {
  kill_descendants();
  close_fd(&master);
  explicit_bzero(owner, sizeof(owner));
  explicit_bzero(queued, sizeof(queued));
  queued_size = 0;
  overflow = false;
  expiry = next_auth = 0;
}
static int start_terminal(const char *session, uint64_t expires_ms) {
  if (child || master >= 0 || !terminal_enabled() ||
      expires_ms <= boottime_ms() || mgmt_test)
    return -1;
  char full[768];
  path_name(full, sizeof(full), TERMINAL_HOME);
  if (mkdir(full, 0700) && errno != EEXIST)
    return -1;
  /* The shell owns this 0700 directory. Keep a path descriptor while root
   * lacks DAC override, then enter it after switching to the shell UID. */
  int home = fixed_open(TERMINAL_HOME, O_PATH | O_DIRECTORY, 0);
  struct stat st;
  if (home < 0 || fstat(home, &st) || !S_ISDIR(st.st_mode) ||
      (st.st_uid != 0 && st.st_uid != TERMINAL_UID) || (st.st_mode & 0077) ||
      fchownat(home, "", TERMINAL_UID, TERMINAL_UID, AT_EMPTY_PATH)) {
    close_fd(&home);
    return -1;
  }
  master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC | O_NONBLOCK);
  char slave_name[128];
  if (master < 0 || grantpt(master) || unlockpt(master) ||
      ptsname_r(master, slave_name, sizeof(slave_name))) {
    close_fd(&master);
    close_fd(&home);
    return -1;
  }
  int slave = open(slave_name, O_RDWR | O_NOCTTY | O_CLOEXEC);
  if (slave < 0) {
    close_fd(&master);
    close_fd(&home);
    return -1;
  }
  struct winsize size = {.ws_row = 24, .ws_col = 100};
  if (ioctl(slave, TIOCSWINSZ, &size)) {
    close_fd(&slave);
    close_fd(&master);
    close_fd(&home);
    return -1;
  }
  const char *group = "/sys/fs/cgroup/management-terminal";
  if (mkdir(group, 0755) && errno != EEXIST) {
    close_fd(&slave);
    close_fd(&master);
    close_fd(&home);
    return -1;
  }
  int membership = fixed_open("/sys/fs/cgroup/management-terminal/cgroup.procs",
                              O_WRONLY, 0);
  struct statfs filesystem;
  if (membership < 0 || fstatfs(membership, &filesystem) ||
      (unsigned long)filesystem.f_type != (unsigned long)CGROUP2_SUPER_MAGIC) {
    close_fd(&membership);
    close_fd(&slave);
    close_fd(&master);
    close_fd(&home);
    return -1;
  }
  int memory =
      fixed_open("/sys/fs/cgroup/management-terminal/memory.max", O_WRONLY, 0);
  int oom = fixed_open("/sys/fs/cgroup/management-terminal/memory.oom.group",
                       O_WRONLY, 0);
  if (memory < 0 || oom < 0 || full_write(memory, "8388608\n", 8) ||
      full_write(oom, "1\n", 2)) {
    close_fd(&memory);
    close_fd(&oom);
    close_fd(&membership);
    close_fd(&slave);
    close_fd(&master);
    close_fd(&home);
    return -1;
  }
  close_fd(&memory);
  close_fd(&oom);
  pid_t parent = getpid();
  child = fork();
  if (child == 0) {
    struct rlimit cpu = {30, 30}, memory = {64 * 1024 * 1024, 64 * 1024 * 1024},
                  processes = {16, 16}, files = {64, 64},
                  file_size = {4 * 1024 * 1024, 4 * 1024 * 1024};
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent ||
        setsid() < 0 || ioctl(slave, TIOCSCTTY, 0) || dup2(slave, 0) < 0 ||
        dup2(slave, 1) < 0 || dup2(slave, 2) < 0 ||
        setrlimit(RLIMIT_CPU, &cpu) || setrlimit(RLIMIT_AS, &memory) ||
        setrlimit(RLIMIT_NPROC, &processes) ||
        setrlimit(RLIMIT_NOFILE, &files) || setrlimit(RLIMIT_FSIZE, &file_size))
      _exit(125);
    char pid_text[32];
    int pid_length =
        snprintf(pid_text, sizeof(pid_text), "%ld\n", (long)getpid());
    if (full_write(membership, pid_text, (size_t)pid_length))
      _exit(125);
    for (int fd = 3; fd < 128; fd++)
      if (fd != home)
        close(fd);
    umask(077);
    if (setgroups(0, NULL) ||
        setresgid(TERMINAL_UID, TERMINAL_UID, TERMINAL_UID) ||
        setresuid(TERMINAL_UID, TERMINAL_UID, TERMINAL_UID) || fchdir(home))
      _exit(125);
    close_fd(&home);
    struct __user_cap_header_struct header = {.version =
                                                  _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct caps[2] = {{0}, {0}};
    if (syscall(SYS_capset, &header, caps) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
        prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
      _exit(125);
    sigset_t mask;
    sigemptyset(&mask);
    if (sigprocmask(SIG_SETMASK, &mask, NULL))
      _exit(125);
    char *const argv[] = {"/bin/sh", "-i", NULL};
    char *const env[] = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                         "HOME=" TERMINAL_HOME,
                         "USER=termd",
                         "LOGNAME=termd",
                         "TERM=xterm-256color",
                         "LANG=C",
                         NULL};
    execve(argv[0], argv, env);
    _exit(127);
  }
  close_fd(&membership);
  close_fd(&slave);
  close_fd(&home);
  if (child < 0) {
    child = 0;
    close_fd(&master);
    return -1;
  }
  strcpy(owner, session);
  expiry = expires_ms;
  next_auth = boottime_ms() + 1000;
  return 0;
}
int terminal_fd(void) { return master; }
void terminal_ready(void) {
  if (master < 0)
    return;
  for (unsigned count = 0; count < 4; count++) {
    unsigned char buffer[1024];
    ssize_t n = read(master, buffer, sizeof(buffer));
    if (n < 0 && (errno == EINTR || errno == EAGAIN))
      return;
    if (n <= 0) {
      close_fd(&master);
      return;
    }
    if ((size_t)n > sizeof(queued) - queued_size) {
      terminal_shutdown();
      overflow = true;
      return;
    }
    memcpy(queued + queued_size, buffer, (size_t)n);
    queued_size += (size_t)n;
  }
}
bool terminal_reaped(pid_t pid, int status) {
  (void)status;
  if (pid != child)
    return false;
  child = 0;
  terminal_shutdown();
  return true;
}
uint64_t terminal_tick(void) {
  uint64_t now = boottime_ms();
  if (!child && master < 0)
    return UINT64_MAX;
  if (now >= expiry || !terminal_enabled()) {
    terminal_shutdown();
    return UINT64_MAX;
  }
  if (now >= next_auth) {
    char payload[96], reply[1024];
    snprintf(payload, sizeof(payload), "{\"token\":\"%s\"}", owner);
    struct json json;
    uint64_t status = 0;
    int n =
        ipc_rpc(AUTH, "session.validate", payload, reply, sizeof(reply), 300);
    explicit_bzero(payload, sizeof(payload));
    if (n <= 0 || json_parse(&json, reply, (size_t)n) ||
        json_uint(&json, json_get(&json, 0, "status"), &status) ||
        status != 200) {
      terminal_shutdown();
      return UINT64_MAX;
    }
    next_auth = now + 1000;
  }
  return next_auth < expiry ? next_auth : expiry;
}
int terminal_operation(const char *operation, const struct json *json,
                       int params, const char *session, uint64_t expires_ms,
                       char *out, size_t cap) {
  if (strlen(session) != 64 || params < 0 || json->t[params].type != '{')
    return -1;
  if ((child || master >= 0) && strcmp(owner, session))
    return -1;
  if (expires_ms <= boottime_ms()) {
    if (!strcmp(owner, session))
      terminal_shutdown();
    return -1;
  }
  if (!strcmp(operation, "terminal.open")) {
    if (json_keys(json, params, NULL, 0) || start_terminal(session, expires_ms))
      return -1;
  } else if (!strcmp(operation, "terminal.close")) {
    if (json_keys(json, params, NULL, 0))
      return -1;
    terminal_shutdown();
  } else if (!strcmp(operation, "terminal.write")) {
    const char *const fields[] = {"data"};
    char encoded[1373];
    unsigned char decoded[1032];
    if (master < 0 || json_keys(json, params, fields, 1) ||
        settings_string(json, params, "data", encoded, sizeof(encoded), true) <
            0)
      return -1;
    size_t length = strlen(encoded);
    if (length % 4)
      return -1;
    int n =
        EVP_DecodeBlock(decoded, (const unsigned char *)encoded, (int)length);
    if (n < 0)
      return -1;
    if (length && encoded[length - 1] == '=')
      n--;
    if (length > 1 && encoded[length - 2] == '=')
      n--;
    if (n < 0 || n > 1024)
      return -1;
    char canonical[1377];
    EVP_EncodeBlock((unsigned char *)canonical, decoded, n);
    if (strcmp(canonical, encoded) || write(master, decoded, (size_t)n) != n)
      return -1;
    explicit_bzero(decoded, sizeof(decoded));
    explicit_bzero(encoded, sizeof(encoded));
  } else if (!strcmp(operation, "terminal.resize")) {
    const char *const fields[] = {"rows", "cols"};
    unsigned rows, cols;
    if (master < 0 || json_keys(json, params, fields, 2) ||
        settings_integer(json, params, "rows", 5, 100, &rows) ||
        settings_integer(json, params, "cols", 20, 240, &cols))
      return -1;
    struct winsize size = {.ws_row = (unsigned short)rows,
                           .ws_col = (unsigned short)cols};
    if (ioctl(master, TIOCSWINSZ, &size))
      return -1;
  } else if (!strcmp(operation, "terminal.read")) {
    if (json_keys(json, params, NULL, 0))
      return -1;
  } else
    return -1;
  terminal_ready();
  char encoded[4 * ((TERMINAL_QUEUE + 2) / 3) + 1];
  EVP_EncodeBlock((unsigned char *)encoded, queued, (int)queued_size);
  int n = snprintf(
      out, cap, "{\"open\":%s,\"uid\":2104,\"data\":\"%s\",\"overflow\":%s}",
      master >= 0 ? "true" : "false", encoded, overflow ? "true" : "false");
  if (n < 0 || (size_t)n >= cap)
    return -1;
  explicit_bzero(queued, queued_size);
  queued_size = 0;
  return n;
}
