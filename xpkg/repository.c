/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _POSIX_C_SOURCE 200809L
#include "repository.h"
#include "progress.h"
#include "memory.h"
#include "rpk.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysinfo.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifndef RPK_WGET_PATH
#define RPK_WGET_PATH "/usr/bin/wget"
#endif
static long elapsed(const struct timespec *start) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return now.tv_sec - start->tv_sec;
}
static int fetch(const char *url, size_t limit, unsigned char **data,
                 size_t *length, int output_fd, size_t expected, const char *label,
                 char *error, size_t es) {
  int fds[2], status = 0, ok = 0;
  pid_t pid;
  size_t used = 0;
  unsigned char *buf = NULL;
  unsigned char chunk[65536];
  struct timespec start;
  struct rpk_progress progress;
  const unsigned char *c;
  *data = NULL;
  *length = 0;
  if (!url || strlen(url) > 2048 ||
      (!strncmp(url, "http://", 7)    ? !url[7]
       : !strncmp(url, "https://", 8) ? !url[8]
                                      : 1) ||
      expected > limit || !limit || limit > (output_fd >= 0 ? 64u * 1024u * 1024u : RPK_TMPFS_BYTES))
    goto invalid;
  for (c = (const unsigned char *)url; *c; c++)
    if (*c <= 32 || *c >= 127 || *c == '@')
      goto invalid;
  if (rpk_memory_available() < (uint64_t)limit + 16u * 1024u * 1024u)
    goto invalid;
  if (output_fd < 0) {
    buf = malloc(limit);
    if (!buf)
      goto invalid;
  }
  if (pipe(fds)) {
    free(buf);
    goto invalid;
  }
  pid = fork();
  if (pid < 0) {
    close(fds[0]);
    close(fds[1]);
    free(buf);
    goto invalid;
  }
  if (pid == 0) {
    char *const argv[] = {RPK_WGET_PATH, "-q", "-O", "-", (char *)url, NULL};
    char *const env[] = {"PATH=/usr/bin:/bin", "HOME=/nonexistent", NULL};
    int nullfd;
    close(fds[0]);
    if (dup2(fds[1], STDOUT_FILENO) < 0)
      _exit(127);
    close(fds[1]);
    nullfd = open("/dev/null", O_RDWR);
    if (nullfd < 0)
      _exit(127);
    if (dup2(nullfd, STDIN_FILENO) < 0 || dup2(nullfd, STDERR_FILENO) < 0)
      _exit(127);
    if (nullfd > STDERR_FILENO)
      close(nullfd);
    execve(RPK_WGET_PATH, argv, env);
    _exit(127);
  }
  close(fds[1]);
  clock_gettime(CLOCK_MONOTONIC, &start);
  if (label) rpk_progress_start(&progress, label, expected);
  while (elapsed(&start) < 60) {
    struct pollfd p = {fds[0], POLLIN, 0};
    int n = poll(&p, 1, 1000);
    ssize_t got;
    unsigned char excess;
    if (n < 0) {
      if (errno == EINTR)
        continue;
      break;
    }
    if (!n)
      continue;
    size_t remaining = used < limit ? limit - used : 1;
    if (output_fd >= 0 && remaining > sizeof(chunk)) remaining = sizeof(chunk);
    got = read(fds[0], used == limit ? &excess :
               output_fd >= 0 ? chunk : buf + used, remaining);
    if (got < 0) {
      if (errno == EINTR)
        continue;
      break;
    }
    if (!got) {
      ok = 1;
      break;
    }
    if (used == limit)
      break;
    if (output_fd >= 0) {
      size_t written = 0;
      while (written < (size_t)got) {
        ssize_t amount = write(output_fd,chunk+written,(size_t)got-written);
        if (amount < 0 && errno == EINTR) continue;
        if (amount <= 0) break;
        written += (size_t)amount;
      }
      if (written != (size_t)got) break;
    }
    used += (size_t)got;
    if (label) rpk_progress_update(&progress, used, 0);
  }
  close(fds[0]);
  if (ok) {
    for (;;) {
      pid_t waited = waitpid(pid, &status, WNOHANG);
      if (waited == pid)
        break;
      if (waited < 0) {
        if (errno == EINTR)
          continue;
        ok = 0;
        break;
      }
      if (elapsed(&start) >= 60) {
        ok = 0;
        break;
      }
      (void)poll(NULL, 0, 10);
    }
  }
  if (!ok) {
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0)
      if (errno != EINTR)
        break;
  }
  if (ok && WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
      (!expected || used == expected)) {
    if (label) rpk_progress_update(&progress, used, 1);
    *data = buf;
    *length = used;
    return 0;
  }
  if (label) fputc('\n', stderr);
  free(buf);
  if (es)
    snprintf(error, es, "download failed, exceeded byte bound, or timed out");
  return -1;
invalid:
  if (es)
    snprintf(error, es,
             "invalid download URL, byte limit, or unavailable memory");
  return -1;
}

int rpk_fetch_memory(const char *url, size_t limit, unsigned char **data,
                     size_t *length, char *error, size_t error_size) {
  return fetch(url,limit,data,length,-1,0,NULL,error,error_size);
}
int rpk_fetch_file(const char *url, size_t limit, int output_fd,
                   size_t *length, char *error, size_t error_size) {
  unsigned char *unused = NULL;
  if (output_fd < 0) {
    if (error_size) snprintf(error,error_size,"invalid firmware staging descriptor");
    return -1;
  }
  return fetch(url,limit,&unused,length,output_fd,0,NULL,error,error_size);
}

int rpk_fetch_memory_progress(const char *url, size_t limit, size_t expected,
                              const char *label, unsigned char **data,
                              size_t *length, char *error, size_t error_size) {
  return fetch(url,limit,data,length,-1,expected,label,error,error_size);
}
int rpk_fetch_file_progress(const char *url, size_t limit, size_t expected,
                            const char *label, int output_fd, size_t *length,
                            char *error, size_t error_size) {
  unsigned char *unused = NULL;
  if (output_fd < 0) {
    if (error_size) snprintf(error,error_size,"invalid firmware staging descriptor");
    return -1;
  }
  return fetch(url,limit,&unused,length,output_fd,expected,label,error,error_size);
}
