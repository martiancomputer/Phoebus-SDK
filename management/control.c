/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "common.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t input_stopped;
static void input_signal(int sig) {
  (void)sig;
  input_stopped = 1;
}
static int password_input(const char *prompt, char *out, size_t cap) {
  struct termios old, new;
  bool terminal = isatty(STDIN_FILENO), changed = false;
  if (terminal) {
    if (tcgetattr(STDIN_FILENO, &old))
      return -1;
    new = old;
    new.c_lflag &= ~ECHO;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &new))
      return -1;
    changed = true;
    fprintf(stderr, "%s", prompt);
  }
  size_t n = 0;
  bool invalid = false;
  char ch;
  for (;;) {
    if (input_stopped) {
      invalid = true;
      break;
    }
    ssize_t got = read(STDIN_FILENO, &ch, 1);
    if (got < 0 && errno == EINTR)
      continue;
    if (got <= 0) {
      invalid = true;
      break;
    }
    if (ch == '\n')
      break;
    if (ch == '\r')
      continue;
    if (!ch || n + 1 >= cap) {
      invalid = true;
      continue;
    }
    out[n++] = ch;
  }
  if (changed) {
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
    fputc('\n', stderr);
  }
  out[n] = 0;
  return invalid ? -1 : (int)n;
}
int ctl_main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "wifi-check")) {
    char reply[2048];
    int n =
        ipc_rpc(SUPERVISOR, "wifi.inspect", "{}", reply, sizeof(reply), 2500);
    if (n < 0)
      return 1;
    puts(reply);
    return 0;
  }
  struct rlimit core = {0, 0};
  setrlimit(RLIMIT_CORE, &core);
  struct sigaction action = {.sa_handler = input_signal};
  sigemptyset(&action.sa_mask);
  sigaction(SIGINT, &action, NULL);
  sigaction(SIGTERM, &action, NULL);
  if (argc == 2 && !strcmp(argv[1], "fingerprint")) {
    char text[80];
    int n = read_small(RUNTIME "/tls/fingerprint", text, sizeof(text));
    if (n != 64)
      return 1;
    printf("SHA256:%s\n", text);
    return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "status")) {
    char reply[2048];
    int n =
        ipc_rpc(SUPERVISOR, "process.status", "{}", reply, sizeof(reply), 300);
    if (n < 0)
      return 1;
    puts(reply);
    return 0;
  }
  if (argc != 2 || strcmp(argv[1], "password")) {
    fprintf(stderr,
            "usage: mgmtctl status|fingerprint|password\nManagement passwords "
            "are entered on stdin, never argv or environment.\n");
    return 2;
  }
  char first[MGMT_PASSWORD_MAX + 1] = {0}, second[MGMT_PASSWORD_MAX + 1] = {0};
  int n = password_input(
      "New management password (12–256 UTF-8 bytes): ", first,
      sizeof(first));
  if (n < 0) {
    explicit_bzero(first, sizeof(first));
    return 1;
  }
  int m = password_input("Repeat password: ", second, sizeof(second));
  if (n < 12 || m != n ||
      !secure_equal(first, second, (size_t)(n > 0 ? n : 0))) {
    explicit_bzero(first, sizeof(first));
    explicit_bzero(second, sizeof(second));
    fprintf(stderr, "Password rejected or confirmation did not match\n");
    return 1;
  }
  char payload[2048], reply[2048];
  struct buffer b;
  buffer_init(&b, payload, sizeof(payload));
  buffer_printf(&b, "{\"password\":");
  buffer_string(&b, first);
  buffer_printf(&b, "}");
  explicit_bzero(first, sizeof(first));
  explicit_bzero(second, sizeof(second));
  if (b.failed || ensure_service(AUTH)) {
    explicit_bzero(payload, sizeof(payload));
    fprintf(stderr, "Authentication service unavailable\n");
    return 1;
  }
  int connected = -1;
  for (unsigned i = 0; i < 100; i++) {
    connected = ipc_connect(AUTH);
    if (connected >= 0) {
      close_fd(&connected);
      break;
    }
    struct timespec t = {.tv_nsec = 20000000};
    nanosleep(&t, NULL);
  }
  int size = ipc_rpc(AUTH, "credential.bootstrap", payload, reply,
                     sizeof(reply), 26000);
  explicit_bzero(payload, sizeof(payload));
  struct json j;
  uint64_t status = 0;
  if (size > 0 && !json_parse(&j, reply, (size_t)size))
    (void)json_uint(&j, json_get(&j, 0, "status"), &status);
  explicit_bzero(reply, sizeof(reply));
  if (status != 200) {
    fprintf(
        stderr,
        "Credential update failed; no durable success was claimed\n");
    return 1;
  }
  puts("Password verifier installed. All prior management sessions revoked. "
       "Persistence follows the active firmware storage mode.");
  return 0;
}
struct observed {
  char name[24];
  pid_t pid;
  uint64_t previous_cpu, start, cpu;
};
static int process_stat(pid_t pid, uint64_t *ticks, uint64_t *start, char *name,
                        size_t cap) {
  char path[96], buf[4096];
  snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
  int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return -1;
  ssize_t n = read(fd, buf, sizeof(buf) - 1);
  close_fd(&fd);
  if (n <= 0)
    return -1;
  buf[n] = 0;
  char *a = strchr(buf, '('), *b = strrchr(buf, ')');
  if (!a || !b || b <= a || b - a >= (ptrdiff_t)cap)
    return -1;
  memcpy(name, a + 1, (size_t)(b - a - 1));
  name[b - a - 1] = 0;
  char *save;
  unsigned field = 3;
  bool found_start = false;
  uint64_t user = 0, system = 0;
  for (char *p = strtok_r(b + 2, " ", &save); p;
       p = strtok_r(NULL, " ", &save), field++) {
    if (field == 14)
      user = strtoull(p, NULL, 10);
    if (field == 15)
      system = strtoull(p, NULL, 10);
    if (field == 22) {
      *start = strtoull(p, NULL, 10);
      found_start = true;
      break;
    }
  }
  *ticks = user + system;
  return found_start ? 0 : -1;
}
static bool management_auxiliary(pid_t pid) {
  char path[96], data[2048];
  snprintf(path, sizeof(path), "/proc/%ld/cgroup", (long)pid);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    ssize_t n = read(fd, data, sizeof(data) - 1);
    close(fd);
    if (n > 0) {
      data[n] = 0;
      if (strstr(data, ":/management-terminal\n") ||
          strstr(data, ":/management-config\n"))
        return true;
      for (unsigned slot = 0; slot < 4; slot++) {
        char membership[64];
        snprintf(membership, sizeof(membership), ":/management-ssh-lease%u\n",
                 slot);
        if (strstr(data, membership))
          return true;
      }
    }
  }
  snprintf(path, sizeof(path), "/proc/%ld", (long)pid);
  struct stat st;
  if (!stat(path, &st) && st.st_uid == 2104)
    return true;
  snprintf(path, sizeof(path), "/proc/%ld/exe", (long)pid);
  ssize_t n = readlink(path, data, sizeof(data) - 1);
  if (n > 0) {
    data[n] = 0;
    const char *name = strrchr(data, '/');
    if (name && (!strcmp(name + 1, "ssh-lease-guard") ||
                 !strcmp(name + 1, "access-guard")))
      return true;
  }
  return false;
}
static int process_pss(pid_t pid, bool worker, uint64_t *total,
                       uint64_t *excluded, uint64_t *tables) {
  char path[96], line[512];
  snprintf(path, sizeof(path), "/proc/%ld/smaps", (long)pid);
  FILE *f = fopen(path, "re");
  if (!f)
    return -1;
  bool work = false;
  *total = *excluded = *tables = 0;
  while (fgets(line, sizeof(line), f)) {
    unsigned long long x, y, n;
    if (sscanf(line, "%llx-%llx", &x, &y) == 2) {
      const char *label = " [anon:argon2-work]\n";
      size_t len = strlen(line), suffix = strlen(label);
      work = worker && len >= suffix && !strcmp(line + len - suffix, label);
    } else if (sscanf(line, "Pss: %llu kB", &n) == 1) {
      *total += n;
      if (work)
        *excluded += n;
    }
  }
  fclose(f);
  snprintf(path, sizeof(path), "/proc/%ld/smaps_rollup", (long)pid);
  f = fopen(path, "re");
  if (f) {
    while (fgets(line, sizeof(line), f)) {
      unsigned long long n;
      if (sscanf(line, "Pss: %llu kB", &n) == 1)
        *total = n;
    }
    fclose(f);
  }
  snprintf(path, sizeof(path), "/proc/%ld/status", (long)pid);
  f = fopen(path, "re");
  if (f) {
    while (fgets(line, sizeof(line), f)) {
      unsigned long long n;
      if (sscanf(line, "VmPTE: %llu kB", &n) == 1)
        *tables = n;
    }
    fclose(f);
  }
  return 0;
}
int bench_main(int argc, char **argv) {
  unsigned seconds = 300;
  if (argc == 2) {
    char *tail;
    unsigned long value = strtoul(argv[1], &tail, 10);
    if (*tail || value < 1 || value > 3600)
      return 2;
    seconds = (unsigned)value;
  } else if (argc != 1)
    return 2;
  struct stat runtime_image, worker_image;
  if (stat(mgmt_executable, &runtime_image) ||
      stat(worker_executable, &worker_image))
    return 1;
  struct observed observed[64] = {0};
  uint64_t peak = 0, peak_work = 0, peak_raw = 0, peak_pte = 0, missing = 0,
           cpu_ticks = 0, worker_ticks = 0, tool_ticks = 0;
  uint64_t begin = boottime_ms(), end = begin + seconds * 1000u;
  long hz = sysconf(_SC_CLK_TCK);
  if (hz <= 0)
    return 1;
  struct utsname system;
  uname(&system);
  char metadata[2048];
  struct buffer meta;
  buffer_init(&meta, metadata, sizeof(metadata));
  buffer_printf(
      &meta,
      "{\"record\":\"build\",\"bsp_revision\":\"%s\",\"sdk_revision\":\"%s\","
      "\"management_source_sha256\":\"%s\",\"kernel\":",
      MGMT_BSP_REV, MGMT_SDK_REV, MGMT_SOURCE_DIGEST);
  buffer_string(&meta, system.release);
  buffer_printf(
      &meta,
      ",\"compiler\":\"GCC "
      "%u.%u.%u\",\"board_revision\":\"operator-required\",\"topology\":"
      "\"operator-required\",\"traffic_generator\":\"operator-required\","
      "\"offload_state\":\"operator-required\",\"tls_configuration\":\"TLS "
      ">=1.2, per-boot P-256 self-signed certificate\"}",
      __GNUC__, __GNUC_MINOR__, __GNUC_PATCHLEVEL__);
  if (!meta.failed)
    puts(metadata);
  printf("{\"record\":\"start\",\"profile\":\"ram-trial\",\"test_build\":%s,"
         "\"sampling_ms\":100,\"pss_limit_kib\":20480,\"kdf_memory_kib\":19456,"
         "\"kdf_passes\":2,\"kdf_parallelism\":1,\"raw_measurements_are_not_"
         "release_acceptance\":true}\n",
         mgmt_test ? "true" : "false");
  while (boottime_ms() < end) {
    /* Never silently omit protected services when procfs access is denied. */
    char known[512];
    if (read_small(RUNTIME "/pids", known, sizeof(known)) > 0) {
      char *save;
      for (char *line = strtok_r(known, "\n", &save); line;
           line = strtok_r(NULL, "\n", &save)) {
        char label[24], path[96];
        long pid;
        struct stat st;
        if (sscanf(line, "%23s %ld", label, &pid) == 2 && pid > 0 &&
            pid <= INT32_MAX) {
          snprintf(path, sizeof(path), "/proc/%ld/exe", pid);
          if (stat(path, &st) && (errno == EACCES || errno == EPERM))
            missing++;
        }
      }
    }
    DIR *processes = opendir("/proc");
    if (!processes)
      return 1;
    bool seen[64] = {0};
    uint64_t total = 0, working = 0, pte = 0;
    unsigned count = 0, workers = 0;
    struct dirent *entry;
    while ((entry = readdir(processes))) {
      char *tail;
      long pid = strtol(entry->d_name, &tail, 10);
      if (*tail || pid < 1 || pid > INT32_MAX)
        continue;
      char path[96];
      struct stat executable;
      snprintf(path, sizeof(path), "/proc/%ld/exe", pid);
      if (stat(path, &executable))
        continue;
      bool is_worker = executable.st_dev == worker_image.st_dev &&
                       executable.st_ino == worker_image.st_ino;
      bool is_runtime = executable.st_dev == runtime_image.st_dev &&
                        executable.st_ino == runtime_image.st_ino;
      if (!is_worker && !is_runtime && !management_auxiliary((pid_t)pid))
        continue;
      ++count;
      if (is_worker)
        ++workers;
      char name[32];
      uint64_t ticks = 0, start = 0, pss = 0, work = 0, table = 0;
      if (process_stat((pid_t)pid, &ticks, &start, name, sizeof(name)) ||
          process_pss((pid_t)pid, is_worker, &pss, &work, &table)) {
        missing++;
        continue;
      }
      unsigned slot = 64;
      for (unsigned i = 0; i < 64; i++)
        if (observed[i].pid == pid && observed[i].start == start) {
          slot = i;
          break;
        }
      if (slot == 64)
        for (unsigned i = 0; i < 64; i++)
          if (!observed[i].pid) {
            slot = i;
            break;
          }
      if (slot == 64) {
        missing++;
        continue;
      }
      uint64_t delta = 0;
      if (observed[slot].pid == pid && observed[slot].start == start &&
          ticks >= observed[slot].previous_cpu)
        delta = ticks - observed[slot].previous_cpu;
      else if (start >= begin * (uint64_t)hz / 1000)
        delta = ticks;
      cpu_ticks += delta;
      if (is_worker)
        worker_ticks += delta;
      if (pid == getpid())
        tool_ticks += delta;
      observed[slot].pid = (pid_t)pid;
      observed[slot].start = start;
      observed[slot].previous_cpu = ticks;
      seen[slot] = true;
      total += pss;
      working += work;
      pte += table;
    }
    closedir(processes);
    for (unsigned i = 0; i < 64; i++)
      if (!seen[i])
        observed[i].pid = 0;
    if (workers > 1 || working > MGMT_KDF_MAX_KIB)
      missing++;
    uint64_t adjusted = total >= working ? total - working : total;
    if (adjusted > peak)
      peak = adjusted;
    if (total > peak_raw)
      peak_raw = total;
    if (working > peak_work)
      peak_work = working;
    if (pte > peak_pte)
      peak_pte = pte;
    printf("{\"record\":\"sample\",\"elapsed_ms\":%llu,\"process_count\":%u,"
           "\"pss_kib\":%llu,\"working_pss_kib\":%llu,\"adjusted_pss_kib\":%"
           "llu,\"page_tables_kib\":%llu,\"including_page_tables_kib\":%llu}\n",
           (unsigned long long)(boottime_ms() - begin), count,
           (unsigned long long)total, (unsigned long long)working,
           (unsigned long long)adjusted, (unsigned long long)pte,
           (unsigned long long)(adjusted + pte));
    fflush(stdout);
    struct timespec wait = {.tv_nsec = 100000000};
    nanosleep(&wait, NULL);
  }
  double factor = 100000.0 / (double)hz / (double)(boottime_ms() - begin);
  printf("{\"record\":\"summary\",\"peak_adjusted_pss_kib\":%llu,\"peak_pss_"
         "kib\":%llu,\"peak_working_pss_kib\":%llu,\"peak_page_tables_kib\":%"
         "llu,\"sampled_cpu_percent_one_core\":%.3f,\"sampled_kdf_cpu_percent_"
         "one_core\":%.3f,\"sampled_measurement_cpu_percent_one_core\":%.3f,"
         "\"sampled_backend_cpu_percent_one_core\":%.3f,\"unreadable_or_exited_"
         "process_samples\":%llu,\"observed_pss_gate\":\"%s\",\"release_"
         "gates\":\"UNMEASURED\",\"cpu_method\":\"sampled-process-accounting; "
         "short-lived exit tails may be missed\"}\n",
         (unsigned long long)peak, (unsigned long long)peak_raw,
         (unsigned long long)peak_work, (unsigned long long)peak_pte,
         (double)cpu_ticks * factor, (double)worker_ticks * factor,
         (double)tool_ticks * factor,
         (double)(cpu_ticks - worker_ticks - tool_ticks) * factor,
         (unsigned long long)missing,
         peak <= MGMT_PSS_KIB && !missing ? "pass" : "fail-or-incomplete");
  return 0;
}
