/* SPDX-License-Identifier: GPL-2.0-or-later
 * Fixed s6-supervised SSH lease guardian. No command or path comes from HTTP.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static volatile sig_atomic_t stopping;
static void stop(int signal_number) {
  (void)signal_number;
  stopping = 1;
}
static uint64_t now_seconds(void) {
  struct timespec value;
  if (clock_gettime(CLOCK_BOOTTIME, &value))
    return UINT64_MAX;
  return (uint64_t)value.tv_sec;
}
static int write_all(int fd, const char *text, size_t length) {
  size_t offset = 0;
  while (offset < length) {
    ssize_t n = write(fd, text + offset, length - offset);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return -1;
    offset += (size_t)n;
  }
  return 0;
}
int main(int argc, char **argv) {
  if (argc != 2 || strlen(argv[1]) != 1 || argv[1][0] < '0' ||
      argv[1][0] > '3' || geteuid() != 0)
    return 2;
  unsigned slot = (unsigned)(argv[1][0] - '0');
  char directory[192], path[256], group[128], number[32], port[32];
  snprintf(directory, sizeof(directory),
           "/run/router-mgmt/mgmtd/administration/ssh-lease%u", slot);
  snprintf(path, sizeof(path), "%s/expires", directory);
  int expiry_fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  struct stat st;
  struct statfs fs;
  if (expiry_fd < 0 || fstat(expiry_fd, &st) || !S_ISREG(st.st_mode) ||
      st.st_uid || (st.st_mode & 0077) || fstatfs(expiry_fd, &fs) ||
      ((unsigned long)fs.f_type != (unsigned long)TMPFS_MAGIC &&
       (unsigned long)fs.f_type != (unsigned long)RAMFS_MAGIC))
    return 2;
  ssize_t length = read(expiry_fd, number, sizeof(number) - 1);
  close(expiry_fd);
  if (length <= 0 || length >= (ssize_t)sizeof(number) - 1)
    return 2;
  number[length] = 0;
  char *end;
  errno = 0;
  uint64_t expiry = strtoull(number, &end, 10), now = now_seconds();
  if (errno || (*end && strcmp(end, "\n")) || expiry <= now ||
      expiry - now > 3600)
    return 2;
  snprintf(number, sizeof(number), "%llu", (unsigned long long)(expiry - now));
  snprintf(port, sizeof(port), "0.0.0.0:%u", 2230u + slot);
  snprintf(group, sizeof(group), "/sys/fs/cgroup/management-ssh-lease%u", slot);
  if (mkdir(group, 0755) && errno != EEXIST)
    return 2;
  snprintf(path, sizeof(path), "%s/cgroup.kill", group);
  int kill_fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
  if (kill_fd < 0 || fstatfs(kill_fd, &fs) || (unsigned long)fs.f_type != (unsigned long)CGROUP2_SUPER_MAGIC)
    return 2;
  if (write_all(kill_fd, "1\n", 2))
    return 2;
  snprintf(path, sizeof(path), "%s/cgroup.procs", group);
  int membership = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
  if (membership < 0)
    return 2;
  struct sigaction action = {.sa_handler = stop};
  sigemptyset(&action.sa_mask);
  sigaction(SIGTERM, &action, NULL);
  sigaction(SIGINT, &action, NULL);
  sigset_t mask;
  sigemptyset(&mask);
  if (sigprocmask(SIG_SETMASK, &mask, NULL))
    return 2;
  pid_t parent = getpid(), child = fork();
  if (child == 0) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
      _exit(125);
    char pid_text[32];
    int n = snprintf(pid_text, sizeof(pid_text), "%ld\n", (long)getpid());
    if (write_all(membership, pid_text, (size_t)n))
      _exit(125);
    for (int fd = 3; fd < 128; fd++)
      close(fd);
    snprintf(path, sizeof(path), "/run/router-ssh-lease%u", slot);
    char *const command[] = {"/sbin/dropbear",
                             "-F",
                             "-E",
                             "-w",
                             "-s",
                             "-G",
                             "admin",
                             "-j",
                             "-k",
                             "-T",
                             "3",
                             "-I",
                             "300",
                             "-M",
                             number,
                             "-D",
                             path,
                             "-l",
                             "br0",
                             "-p",
                             port,
                             "-r",
                             "/etc/dropbear/dropbear_ecdsa_host_key",
                             NULL};
    char *const environment[] = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C",
                                 NULL};
    execve(command[0], command, environment);
    _exit(127);
  }
  close(membership);
  if (child < 0)
    return 2;
  struct __user_cap_header_struct header = {.version =
                                                _LINUX_CAPABILITY_VERSION_3};
  struct __user_cap_data_struct capabilities[2] = {{0}, {0}};
  if (syscall(SYS_capset, &header, capabilities) ||
      prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
    stopping = 1;
  int status = 0;
  while (!stopping && now_seconds() < expiry) {
    pid_t reaped = waitpid(child, &status, WNOHANG);
    if (reaped == child) {
      child = 0;
      break;
    }
    if (reaped < 0 && errno != EINTR)
      break;
    struct timespec interval = {.tv_sec = 1};
    (void)nanosleep(&interval, NULL);
  }
  (void)write_all(kill_fd, "1\n", 2);
  close(kill_fd);
  if (child) {
    (void)kill(child, SIGKILL);
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {
    }
  }
  (void)0;
  return 0;
}
