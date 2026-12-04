/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "services.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#define LIMIT 32
struct service {
  char name[64], exec[512];
  char args[32][512], after[32][64];
  unsigned argc, deps;
  uid_t uid;
  gid_t gid;
  int enabled, restart;
};
static int fail(char *e, unsigned n, const char *s) {
  if (n)
    snprintf(e, n, "%s", s);
  return -1;
}
static int name_ok(const char *s) {
  unsigned n = 0;
  if (!*s)
    return 0;
  for (; *s; s++, n++)
    if (!isalnum((unsigned char)*s) && *s != '-' && *s != '_')
      return 0;
  return n < 64;
}
static int exec_ok(const char *v) {
  const char *p;
  if (strncmp(v, "/run/rpk/bin/", 13) &&
      strncmp(v, "/run/rpk/current/tree/", 22) && strncmp(v, "/usr/local/", 11))
    return 0;
  for (p = v + 1; *p;) {
    const char *q = strchr(p, '/');
    size_t len = q ? (size_t)(q - p) : strlen(p);
    if (!len || (len == 1 && p[0] == '.') || (len == 2 && !memcmp(p, "..", 2)))
      return 0;
    for (size_t i = 0; i < len; i++)
      if ((unsigned char)p[i] < 33 || (unsigned char)p[i] > 126)
        return 0;
    if (!q)
      return 1;
    p = q + 1;
  }
  return 0;
}
static int read_service(const char *path, struct service *s, char *e,
                        unsigned n) {
  FILE *f;
  char line[1024];
  unsigned seen = 0;
  struct stat st;
  int fd = open(path, O_RDONLY | O_NOFOLLOW);
  memset(s, 0, sizeof(*s));
  if (fd < 0)
    return fail(e, n, "cannot open service manifest");
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > 32768) {
    close(fd);
    return fail(e, n, "invalid service manifest file");
  }
  f = fdopen(fd, "r");
  if (!f) {
    close(fd);
    return fail(e, n, "cannot read service manifest");
  }
  while (fgets(line, sizeof(line), f)) {
    char *v = strchr(line, '=');
    unsigned bit = 0;
    size_t len = strlen(line);
    if (!len || line[len - 1] != '\n')
      goto bad;
    line[len - 1] = 0;
    if (!*line)
      continue;
    if (!v)
      goto bad;
    *v++ = 0;
    if (!strcmp(line, "name")) {
      bit = 1;
      if (!name_ok(v))
        goto bad;
      strcpy(s->name, v);
    } else if (!strcmp(line, "exec")) {
      bit = 2;
      if (!exec_ok(v) || strlen(v) >= sizeof(s->exec))
        goto bad;
      strcpy(s->exec, v);
    } else if (!strcmp(line, "argv")) {
      if (s->argc == 32 || strlen(v) >= 512)
        goto bad;
      strcpy(s->args[s->argc++], v);
    } else if (!strcmp(line, "after")) {
      if (s->deps == 32 || !name_ok(v))
        goto bad;
      strcpy(s->after[s->deps++], v);
    } else if (!strcmp(line, "run_as")) {
      unsigned u, g;
      char x;
      bit = 4;
      if (sscanf(v, "%u:%u%c", &u, &g, &x) == 2) {
        if (u > 65534 || g > 65534 || !getpwuid(u) || !getgrgid(g))
          goto bad;
        s->uid = u;
        s->gid = g;
      } else {
        struct passwd *pw;
        if (!name_ok(v) || (pw = getpwnam(v)) == NULL)
          goto bad;
        s->uid = pw->pw_uid;
        s->gid = pw->pw_gid;
      }
    } else if (!strcmp(line, "enabled")) {
      bit = 8;
      if (strcmp(v, "true") && strcmp(v, "false"))
        goto bad;
      s->enabled = !strcmp(v, "true");
    } else if (!strcmp(line, "restart")) {
      bit = 16;
      if (strcmp(v, "never") && strcmp(v, "on-failure"))
        goto bad;
      s->restart = !strcmp(v, "on-failure");
    } else
      goto bad;
    if (bit && (seen & bit))
      goto bad;
    seen |= bit;
  }
  if (ferror(f) || seen != 31)
    goto bad;
  fclose(f);
  return 0;
bad:
  fclose(f);
  return fail(e, n, "invalid restricted service declaration");
}
static int load(const char *generation, struct service *s, unsigned *count,
                char *e, unsigned n) {
  char dir[768], path[1024];
  DIR *d;
  struct dirent *de;
  unsigned done = 0, i, j, k, order[LIMIT], used[LIMIT] = {0};
  *count = 0;
  if (snprintf(dir, sizeof(dir), "%s/services", generation) >= (int)sizeof(dir))
    return fail(e, n, "service path too long");
  d = opendir(dir);
  if (!d)
    return errno == ENOENT ? 0 : fail(e, n, "cannot open service directory");
  while ((de = readdir(d))) {
    size_t l = strlen(de->d_name);
    if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
      continue;
    if (*count == LIMIT || l < 9 || strcmp(de->d_name + l - 8, ".service"))
      goto bad;
    if (snprintf(path, sizeof(path), "%s/%s", dir, de->d_name) >=
            (int)sizeof(path) ||
        read_service(path, &s[*count], e, n)) {
      closedir(d);
      return -1;
    }
    if (strlen(s[*count].name) != l - 8 ||
        strncmp(s[*count].name, de->d_name, l - 8))
      goto bad;
    for (i = 0; i < *count; i++)
      if (!strcmp(s[i].name, s[*count].name))
        goto bad;
    (*count)++;
  }
  closedir(d);
  while (done < *count) {
    int progress = 0;
    for (i = 0; i < *count; i++) {
      int ready = 1;
      if (used[i])
        continue;
      for (j = 0; j < s[i].deps; j++) {
        for (k = 0; k < *count; k++)
          if (!strcmp(s[k].name, s[i].after[j]))
            break;
        if (k == *count)
          return fail(e, n, "unknown service dependency");
        if (!used[k] || (s[i].enabled && !s[k].enabled))
          ready = 0;
      }
      if (ready) {
        used[i] = 1;
        order[done++] = i;
        progress = 1;
      }
    }
    if (!progress)
      return fail(e, n, "cyclic or disabled service dependency");
  }
  {
    struct service sorted[LIMIT];
    for (i = 0; i < *count; i++)
      sorted[i] = s[order[i]];
    memcpy(s, sorted, *count * sizeof(*s));
  }
  return 0;
bad:
  closedir(d);
  return fail(e, n, "invalid service directory");
}
int rpk_services_validate(const char *g, char *e, unsigned n) {
  struct service s[LIMIT];
  unsigned count;
  return load(g, s, &count, e, n);
}
static int control(const char *tool, const char *option, const char *path) {
  pid_t pid = fork();
  int status;
  if (pid < 0)
    return -1;
  if (!pid) {
    if (!strcmp(tool, "/bin/s6-svc"))
      execl(tool, tool, "-T5000", "-wD", option, path, (char *)NULL);
    else
      execl(tool, tool, option, path, (char *)NULL);
    _exit(127);
  }
  if (waitpid(pid, &status, 0) < 0)
    return -1;
  return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}
int rpk_services_stop_all(char *e, unsigned n) {
  DIR *d;
  struct dirent *de;
  char dir[512], path[600];
  FILE *f;
  d = opendir("/run/service");
  if (!d) {
    if (errno == ENOENT)
      return 0;
    return fail(e, n, "s6 scandir unavailable");
  }
  while ((de = readdir(d)))
    if (!strncmp(de->d_name, "rpk-", 4) && name_ok(de->d_name + 4)) {
      snprintf(dir, sizeof(dir), "/run/service/%s", de->d_name);
      snprintf(path, sizeof(path), "%s/down", dir);
      f = fopen(path, "w");
      if (!f) {
        closedir(d);
        return fail(e, n, "cannot disable old service");
      }
      fclose(f);
      if (access("/run/service/.s6-svscan/control", F_OK) == 0 &&
          control("/bin/s6-svc", "-d", dir)) {
        closedir(d);
        return fail(e, n, "cannot stop old service");
      }
    }
  closedir(d);
  return 0;
}
int rpk_services_start(const char *g, char *e, unsigned n) {
  struct service s[LIMIT];
  unsigned count, i;
  char dir[512], path[600];
  FILE *f;
  /* Generation paths are embedded only in a fixed trusted wrapper. */
  for (const char *p = g; *p; p++)
    if (!isalnum((unsigned char)*p) && *p != '/' && *p != '-' && *p != '_')
      return fail(e, n, "unsafe generation path");
  if (load(g, s, &count, e, n))
    return -1;
  if (count && access("/run/service", F_OK))
    return fail(e, n, "s6 scandir unavailable");
  if (rpk_services_stop_all(e, n))
    return -1;
  for (i = 0; i < count; i++)
    if (s[i].enabled) {
      snprintf(dir, sizeof(dir), "/run/service/rpk-%.63s", s[i].name);
      if (mkdir(dir, 0700) && errno != EEXIST)
        return fail(e, n, "cannot create s6 service");
      snprintf(path, sizeof(path), "%s/down", dir);
      f = fopen(path, "w");
      if (!f)
        return fail(e, n, "cannot stage s6 service");
      fclose(f);
      snprintf(path, sizeof(path), "%s/run", dir);
      f = fopen(path, "w");
      if (!f)
        return fail(e, n, "cannot write s6 wrapper");
      fprintf(f,
              "#!/bin/sh\nexec /usr/bin/rpk --service-exec "
              "%s/services/%.63s.service\n",
              g, s[i].name);
      if (fclose(f) || chmod(path, 0700))
        return fail(e, n, "cannot finish s6 wrapper");
      snprintf(path, sizeof(path), "%s/finish", dir);
      f = fopen(path, "w");
      if (!f)
        return fail(e, n, "cannot write s6 finish wrapper");
      fputs(s[i].restart ? "#!/bin/sh\n[ \"$1\" -eq 0 ] && [ \"$2\" -eq 0 ] && "
                           "exit 125\nexit 0\n"
                         : "#!/bin/sh\nexit 125\n",
            f);
      if (fclose(f) || chmod(path, 0700))
        return fail(e, n, "cannot finish s6 wrapper");
    }
  if (access("/run/service/.s6-svscan/control", F_OK))
    return 0;
  if (control("/bin/s6-svscanctl", "-a", "/run/service"))
    return fail(e, n, "cannot rescan s6 services");
  for (i = 0; i < count; i++)
    if (s[i].enabled) {
      snprintf(dir, sizeof(dir), "/run/service/rpk-%.63s", s[i].name);
      /* s6-svc waits for supervision and process-up before dependents start. */
      pid_t pid = fork();
      int status;
      if (pid < 0)
        return fail(e, n, "cannot start service control");
      if (!pid) {
        execl("/bin/s6-svc", "s6-svc", "-T5000", "-wu", "-u", dir,
              (char *)NULL);
        _exit(127);
      }
      if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) ||
          WEXITSTATUS(status))
        return fail(e, n, "s6 service failed to start");
    }
  return 0;
}
int rpk_service_exec(const char *p, char *e, unsigned n) {
  struct service s;
  char *argv[34];
  unsigned i;
  if (read_service(p, &s, e, n))
    return -1;
  if (!s.enabled)
    return fail(e, n, "service disabled");
  argv[0] = s.exec;
  for (i = 0; i < s.argc; i++)
    argv[i + 1] = s.args[i];
  argv[i + 1] = NULL;
  if (setgroups(0, NULL) || setgid(s.gid) || setuid(s.uid))
    return fail(e, n, "cannot drop service privileges");
  setenv("PATH", "/run/rpk/bin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
         1);
  unsetenv("LD_LIBRARY_PATH");
  execv(s.exec, argv);
  return fail(e, n, "cannot execute service");
}
