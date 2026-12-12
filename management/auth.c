/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "common.h"
#include <syslog.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "access.h"
#include "admission.h"
struct session {
  char source[INET6_ADDRSTRLEN], id[17];
  uint64_t seen;
  bool tailnet;
  bool used;
  unsigned char digest[32];
  uint64_t created, expires;
  time_t wall;
};
struct login_job {
  char source[INET6_ADDRSTRLEN];
  bool tailnet;
  bool used, generate, cancelled, timed_out, has_result, password_change;
  unsigned char next_password[MGMT_PASSWORD_MAX];
  uint32_t next_length;
  uint64_t session_expires;
  int client;
  char id[49];
  struct worker_input input;
  struct worker_output output;
  uint64_t admitted, started, deadline, generation;
};
struct throttle {
  char source[INET6_ADDRSTRLEN];
  uint64_t window;
  unsigned attempts;
};
struct authentication {
  int ep, listener, signal, timer, workfd, credentials_fd;
  pid_t worker;
  bool provisioned, running;
  struct credential credential;
  struct session sessions[MGMT_SESSIONS];
  unsigned char csrf_key[32];
  struct ipc_client clients[MGMT_IPC_CLIENTS];
  struct login_job active, waiting;
  struct throttle sources[32];
  uint64_t global_window;
  unsigned global_attempts;
};
static unsigned session_count(struct authentication *a) {
  unsigned n = 0;
  for (unsigned i = 0; i < MGMT_SESSIONS; i++)
    n += a->sessions[i].used;
  return n;
}
static void state_report(struct authentication *a) {
  unsigned busy = 0;
  for (unsigned i = 0; i < MGMT_IPC_CLIENTS; i++)
    busy += a->clients[i].fd >= 0;
  if (a->active.used && a->active.cancelled && busy < MGMT_IPC_CLIENTS)
    busy++;
  activity(busy, session_count(a), a->worker);
}
static void revoke_sessions(struct authentication *a) {
  explicit_bzero(a->sessions, sizeof(a->sessions));
  int fd = ipc_connect(SUPERVISOR);
  if (fd >= 0) {
    char msg[256];
    int n = ipc_request(msg, sizeof(msg), "revoke", "auth.revoked", "{}");
    if (n > 0)
      (void)send(fd, msg, (size_t)n, MSG_NOSIGNAL | MSG_DONTWAIT);
    close_fd(&fd);
  }
  state_report(a);
}
static int credential_load(struct authentication *a) {
  int fd = openat(a->credentials_fd, "credentials",
                  O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0)
    return -1;
  struct stat st;
  char buf[513];
  ssize_t n = -1;
  if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == role_uid(AUTH) &&
      !(st.st_mode & 0077) && st.st_nlink == 1 && st.st_size > 0 &&
      st.st_size < 512)
    n = read(fd, buf, sizeof(buf) - 1);
  close_fd(&fd);
  if (n <= 0 || n >= 512)
    return -1;
  buf[n] = 0;
  struct json j;
  uint64_t v, m, t, p;
  char algorithm[16], salt[33], hash[65];
  const char *const keys[] = {"version", "algorithm", "m",   "t",
                              "p",       "salt",      "hash"};
  if (json_parse(&j, buf, (size_t)n) || json_keys(&j, 0, keys, 7) ||
      json_uint(&j, json_get(&j, 0, "version"), &v) || v != 1 ||
      json_uint(&j, json_get(&j, 0, "m"), &m) || m != MGMT_KDF_KIB ||
      json_uint(&j, json_get(&j, 0, "t"), &t) || t != MGMT_KDF_PASSES ||
      json_uint(&j, json_get(&j, 0, "p"), &p) || p != MGMT_KDF_LANES ||
      json_string(&j, json_get(&j, 0, "algorithm"), algorithm,
                  sizeof(algorithm)) < 0 ||
      strcmp(algorithm, "argon2id") ||
      json_string(&j, json_get(&j, 0, "salt"), salt, sizeof(salt)) != 32 ||
      json_string(&j, json_get(&j, 0, "hash"), hash, sizeof(hash)) != 64)
    return -1;
  int result = hex_decode(salt, 16, a->credential.salt) ||
               hex_decode(hash, 32, a->credential.hash);
  explicit_bzero(buf, sizeof(buf));
  explicit_bzero(hash, sizeof(hash));
  return result ? -1 : 0;
}
static void credential_cleanup(struct authentication *a) {
  int copy = dup(a->credentials_fd);
  if (copy < 0)
    return;
  DIR *directory = fdopendir(copy);
  if (!directory) {
    close(copy);
    return;
  }
  bool removed = false;
  struct dirent *entry;
  while ((entry = readdir(directory))) {
    const char *name = entry->d_name;
    if (strlen(name) != 21 || strncmp(name, ".new-", 5))
      continue;
    bool valid = true;
    for (unsigned i = 5; i < 21; i++)
      if (!((name[i] >= '0' && name[i] <= '9') ||
            (name[i] >= 'a' && name[i] <= 'f')))
        valid = false;
    struct stat st;
    if (!valid || fstatat(a->credentials_fd, name, &st, AT_SYMLINK_NOFOLLOW) ||
        !S_ISREG(st.st_mode) || st.st_uid != role_uid(AUTH) ||
        st.st_nlink != 1 || (st.st_mode & 0077))
      continue;
    if (!unlinkat(a->credentials_fd, name, 0))
      removed = true;
  }
  closedir(directory);
  if (removed && (fsync(a->credentials_fd)))
    safe_log("authd", "temporary_cleanup", 503, 0);
}
static int credential_save(struct authentication *a,
                           const struct login_job *job) {
  char salt[33], hash[65], buf[320];
  hex_encode(job->input.salt, 16, salt);
  hex_encode(job->output.hash, 32, hash);
  int n = snprintf(buf, sizeof(buf),
                   "{\"version\":1,\"algorithm\":\"argon2id\",\"m\":%u,\"t\":%"
                   "u,\"p\":%u,\"salt\":\"%s\",\"hash\":\"%s\"}\n",
                   MGMT_KDF_KIB, MGMT_KDF_PASSES, MGMT_KDF_LANES, salt, hash);
  int ret =
      n > 0 && (size_t)n < sizeof(buf)
          ? atomic_write(a->credentials_fd, "credentials", buf, (size_t)n, 0600)
          : -1;
  explicit_bzero(hash, sizeof(hash));
  explicit_bzero(buf, sizeof(buf));
  if (ret) {
    a->provisioned = false;
    revoke_sessions(a);
    return ret;
  }
  memcpy(a->credential.salt, job->input.salt, 16);
  memcpy(a->credential.hash, job->output.hash, 32);
  a->provisioned = true;
  revoke_sessions(a);
  return 0;
}
static int session_find(struct authentication *a, const char *token) {
  unsigned char raw[32], digest[32];
  if (hex_decode(token, 32, raw))
    return -1;
  SHA256(raw, sizeof(raw), digest);
  explicit_bzero(raw, sizeof(raw));
  uint64_t now = boottime_ms();
  int found = -1;
  for (unsigned i = 0; i < MGMT_SESSIONS; i++)
    if (a->sessions[i].used) {
      if (now >= a->sessions[i].expires || guard_blocked(a->sessions[i].source) || (a->sessions[i].tailnet&&!web_policy_read().tailnet)) {
        explicit_bzero(&a->sessions[i], sizeof(a->sessions[i]));
        continue;
      }
      if (secure_equal(a->sessions[i].digest, digest, 32))
        found = (int)i;
    }
  explicit_bzero(digest, sizeof(digest));
  return found;
}
static void csrf_token(struct authentication *a, const struct session *s,
                       char *out) {
  unsigned char digest[32];
  unsigned n = 0;
  HMAC(EVP_sha256(), a->csrf_key, 32, s->digest, 32, digest, &n);
  if (n != 32)
    abort();
  hex_encode(digest, 32, out);
  explicit_bzero(digest, sizeof(digest));
}
static void timestamp(time_t seconds, char *out, size_t cap) {
  struct tm t;
  if (!gmtime_r(&seconds, &t) || !strftime(out, cap, "%Y-%m-%dT%H:%M:%SZ", &t))
    snprintf(out, cap, "1970-01-01T00:00:00Z");
}
static int session_result(struct authentication *a, int index,
                          const char *token, char *out, size_t cap) {
  struct session *s = &a->sessions[index];
  char csrf[65], issued[40], expires[40];
  csrf_token(a, s, csrf);
  timestamp(s->wall, issued, sizeof(issued));
  timestamp(s->wall + (time_t)((s->expires-s->created)/1000), expires, sizeof(expires));
  uint64_t now = boottime_ms(),
           left = now < s->expires ? (s->expires - now + 999) / 1000 : 0;
  struct buffer b;
  buffer_init(&b, out, cap);
  buffer_printf(&b,
                "{\"authenticated\":true,\"session\":{\"issued_at\":\"%s\","
                "\"expires_at\":\"%s\",\"expires_in_seconds\":%llu},\"expires_"
                "boottime_ms\":%llu,\"csrf_token\":\"%s\"",
                issued, expires, (unsigned long long)left,
                (unsigned long long)s->expires, csrf);
  buffer_printf(&b,",\"source\":");
  buffer_string(&b,s->source);
  if (token)
    buffer_printf(&b, ",\"token\":\"%s\"", token);
  buffer_printf(&b, "}");
  explicit_bzero(csrf, sizeof(csrf));
  return b.failed ? -1 : 0;
}
static void client_close(struct authentication *a, unsigned i) {
  if (a->clients[i].fd < 0)
    return;
  close_fd(&a->clients[i].fd);
  if (a->waiting.used && a->waiting.client == (int)i &&
      a->waiting.generation == a->clients[i].generation)
    explicit_bzero(&a->waiting, sizeof(a->waiting));
  if (a->active.used && a->active.client == (int)i &&
      a->active.generation == a->clients[i].generation) {
    a->active.cancelled = true;
    if (a->worker > 0)
      kill(a->worker, SIGKILL);
  }
  state_report(a);
}
static void finish_job(struct authentication *a, struct login_job *j) {
  int client = j->client;
  if (client < 0 || client >= MGMT_IPC_CLIENTS || a->clients[client].fd < 0 ||
      a->clients[client].generation != j->generation || j->cancelled)
    return;
  int fd = a->clients[client].fd;
  if (j->password_change && boottime_ms() >= j->session_expires) {
    reply_send(fd, j->id, 401, "invalid_session", NULL);
    return;
  }
  if (j->timed_out || !j->has_result) {
    safe_log_request("authd", j->id, "kdf_unavailable", 503,
                     boottime_ms() - j->started);
    reply_send(fd, j->id, 503, "authentication_unavailable", NULL);
    return;
  }
  if (!j->output.ok) {
    guard_event("failure",j->source);
    if (!mgmt_test) syslog(LOG_AUTH|LOG_WARNING,"router-event web-failure %s admin argon2id - %s",j->source,j->tailnet?"Tailscale":"LAN");
    safe_log_request("authd", j->id, "invalid_credentials", 401,
                     boottime_ms() - j->started);
    reply_send(fd, j->id, 401, "invalid_credentials", NULL);
    return;
  }
  if (j->generate) {
    if (j->password_change && boottime_ms() >= j->session_expires) {
      reply_send(fd, j->id, 401, "invalid_session", NULL);
      return;
    }
    int ret = credential_save(a, j);
    reply_send(fd, j->id, ret ? 503 : 200,
               ret == -2 ? "durability_uncertain" : "credential_write_failed",
               ret ? NULL : (!persistent_configuration() ? "{\"trial\":true,\"persistent\":false}" : "{\"trial\":false,\"persistent\":true}"));
    return;
  }
  int slot = -1;
  struct web_policy policy=web_policy_read();
  uint64_t now = boottime_ms();
  if ((j->tailnet && !policy.tailnet) || guard_blocked(j->source)) {
    reply_send(fd,j->id,403,"network_denied",NULL);
    return;
  }
  for (unsigned i = 0; i < MGMT_SESSIONS; i++)
    if (!a->sessions[i].used || now >= a->sessions[i].expires) {
      slot = (int)i;
      break;
    }
  if(policy.sessions==1) slot=0;
  if (slot < 0) {
    reply_send(fd, j->id, 429, "session_limit", NULL);
    return;
  }
  unsigned char raw[32];
  char token[65], result[768];
  if (random_bytes(raw, sizeof(raw))) {
    reply_send(fd, j->id, 503, "authentication_unavailable", NULL);
    return;
  }
  hex_encode(raw, sizeof(raw), token);
  if(policy.sessions==1) {
    for(unsigned i=0;i<MGMT_SESSIONS;i++) {
      if(a->sessions[i].used && !mgmt_test) syslog(LOG_AUTH|LOG_NOTICE,"router-event web-replaced %s admin argon2id - %s",a->sessions[i].source,a->sessions[i].tailnet?"Tailscale":"LAN");
      explicit_bzero(&a->sessions[i],sizeof(a->sessions[i]));
    }
  }
  struct session *s = &a->sessions[slot];
  *s = (struct session){.used = true,
                        .created = now,
                        .expires = now + policy.seconds * 1000u,.seen=now,.tailnet=j->tailnet,
                        .wall = time(NULL)};
  SHA256(raw, sizeof(raw), s->digest);
  hex_encode(s->digest,8,s->id);
  strcpy(s->source,j->source);
  explicit_bzero(raw, sizeof(raw));
  if (session_result(a, slot, token, result, sizeof(result)))
    reply_send(fd, j->id, 500, "internal_error", NULL);
  else {
    if (!mgmt_test) syslog(LOG_AUTH | LOG_INFO, "router-event login %s admin argon2id - %s",s->source,s->tailnet?"Tailscale":"LAN");
    size_t len = strlen(result);
    snprintf(result + len - 1, sizeof(result) - len + 1,
             ",\"queue_wait_ms\":%llu,\"kdf_execution_ms\":%llu}",
             (unsigned long long)(j->started - j->admitted),
             (unsigned long long)(boottime_ms() - j->started));
    reply_send(fd, j->id, 200, NULL, result);
  }
  explicit_bzero(token, sizeof(token));
  explicit_bzero(result, sizeof(result));
}
static void start_worker(struct authentication *a) {
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0,
                 pair))
    goto fail;
  if (send(pair[0], &a->active.input, sizeof(a->active.input), MSG_NOSIGNAL) !=
      sizeof(a->active.input)) {
    close(pair[0]);
    close(pair[1]);
    goto fail;
  }
  pid_t parent = getpid(), pid = fork();
  if (!pid) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
      _exit(127);
    if (pair[1] != 3) {
      if (dup2(pair[1], 3) < 0)
        _exit(127);
    } else if (fcntl(3, F_SETFD, 0))
      _exit(127);
    int flags = fcntl(3, F_GETFL);
    if (flags < 0 || fcntl(3, F_SETFL, flags & ~O_NONBLOCK))
      _exit(127);
    for (int f = 4; f < 128; f++)
      close(f);
    sigset_t empty;
    sigemptyset(&empty);
    sigprocmask(SIG_SETMASK, &empty, NULL);
    char *const argv[] = {worker_executable, NULL};
    char *const env[] = {"PATH=/usr/bin:/bin", NULL};
    execve(worker_executable, argv, env);
    _exit(127);
  }
  close(pair[1]);
  if (pid < 0) {
    close(pair[0]);
    goto fail;
  }
  a->worker = pid;
  a->workfd = pair[0];
  a->active.started = boottime_ms();
  a->active.deadline = a->active.started + MGMT_KDF_SECONDS * 1000u;
  explicit_bzero(a->active.input.password, sizeof(a->active.input.password));
  if (epoll_add(a->ep, a->workfd, 4, EPOLLIN | EPOLLRDHUP))
    kill(pid, SIGKILL);
  state_report(a);
  return;
fail:
  a->active.timed_out = true;
  finish_job(a, &a->active);
  if (a->active.client >= 0 && a->active.client < MGMT_IPC_CLIENTS &&
      a->clients[a->active.client].generation == a->active.generation)
    a->clients[a->active.client].deadline = boottime_ms() + 1000;
  explicit_bzero(&a->active, sizeof(a->active));
  state_report(a);
}
static void promote(struct authentication *a) {
  if (a->active.used || !a->waiting.used)
    return;
  a->active = a->waiting;
  explicit_bzero(&a->waiting, sizeof(a->waiting));
  if (a->clients[a->active.client].fd < 0 ||
      a->clients[a->active.client].generation != a->active.generation) {
    explicit_bzero(&a->active, sizeof(a->active));
    return;
  }
  if (!a->active.generate) {
    /* A queued verification must use the current verifier, not a snapshot
     * admitted before an intervening root-console credential replacement. */
    if (!a->provisioned) {
      a->active.timed_out = true;
      finish_job(a, &a->active);
      a->clients[a->active.client].deadline = boottime_ms() + 1000;
      explicit_bzero(&a->active, sizeof(a->active));
      state_report(a);
      return;
    }
    memcpy(a->active.input.salt, a->credential.salt, 16);
    memcpy(a->active.input.expected, a->credential.hash, 32);
  }
  start_worker(a);
}
static bool allow_source(struct authentication *a, const char *source,
                         uint64_t now) {
  unsigned char ip[16];
  if (inet_pton(AF_INET, source, ip) != 1 &&
      inet_pton(AF_INET6, source, ip) != 1)
    return false;
  if (now - a->global_window >= 60000) {
    a->global_window = now;
    a->global_attempts = 0;
  }
  if (a->global_attempts >= 10)
    return false;
  struct throttle *slot = NULL;
  for (unsigned i = 0; i < 32; i++) {
    if (!strcmp(a->sources[i].source, source)) {
      slot = &a->sources[i];
      break;
    }
    if (!a->sources[i].source[0] || now - a->sources[i].window >= 30000)
      slot = &a->sources[i];
  }
  if (!slot)
    return false;
  if (strcmp(slot->source, source) || now - slot->window >= 30000) {
    memset(slot, 0, sizeof(*slot));
    snprintf(slot->source, sizeof(slot->source), "%s", source);
    slot->window = now;
  }
  if (slot->attempts >= 3)
    return false;
  ++slot->attempts;
  ++a->global_attempts;
  return true;
}
static void admit(struct authentication *a, unsigned client, struct request *r,
                  bool generate) {
  const char *const login_keys[] = {"password", "source"};
  const char *const bootstrap_keys[] = {"password"};
  char password[MGMT_PASSWORD_MAX + 1], source[64];
  uint64_t now = boottime_ms();
  int fd = a->clients[client].fd;
  if (json_keys(&r->json, r->payload, generate ? bootstrap_keys : login_keys,
                generate ? 1 : 2)) {
    reply_send(fd, r->id, 400, "invalid_request", NULL);
    return;
  }
  int len = json_string(&r->json, json_get(&r->json, r->payload, "password"),
                        password, sizeof(password));
  if (len <= 0 || (generate && len < 12)) {
    explicit_bzero(password, sizeof(password));
    reply_send(fd, r->id, len == -2 ? 413 : 400, "invalid_password", NULL);
    return;
  }
  if (!generate &&
      (json_string(&r->json, json_get(&r->json, r->payload, "source"), source,
                   sizeof(source)) <= 0 ||
       guard_blocked(source+(!strncmp(source,"ts/",3)?3:0)) || !allow_source(a, source+(!strncmp(source,"ts/",3)?3:0), now))) {
    explicit_bzero(password, sizeof(password));
    reply_send(fd, r->id, 429, "rate_limited", NULL);
    return;
  }
  if (!generate && !a->provisioned) {
    explicit_bzero(password, sizeof(password));
    reply_send(fd, r->id, 503, "authentication_unavailable", NULL);
    return;
  }
  if (a->active.used && a->waiting.used) {
    explicit_bzero(password, sizeof(password));
    reply_send(fd, r->id, 429, "auth_busy", NULL);
    return;
  }
  struct login_job *j = a->active.used ? &a->waiting : &a->active;
  *j = (struct login_job){.used = true,
                          .generate = generate,
                          .client = (int)client,
                          .admitted = now,
                          .deadline = now + MGMT_QUEUE_SECONDS * 1000u,
                          .generation = a->clients[client].generation};
  if(!generate) {
    j->tailnet=!strncmp(source,"ts/",3);
    snprintf(j->source,sizeof(j->source),"%.45s",source+(j->tailnet?3:0));
  }
  snprintf(j->id, sizeof(j->id), "%s", r->id);
  j->input.magic = 0x4b444631;
  j->input.version = 1;
  j->input.generate = generate;
  j->input.length = (uint32_t)len;
  memcpy(j->input.password, password, (size_t)len);
  explicit_bzero(password, sizeof(password));
  if (generate) {
    if (random_bytes(j->input.salt, 16)) {
      explicit_bzero(j, sizeof(*j));
      reply_send(fd, r->id, 503, "authentication_unavailable", NULL);
      return;
    }
  } else {
    memcpy(j->input.salt, a->credential.salt, 16);
    memcpy(j->input.expected, a->credential.hash, 32);
  }
  a->clients[client].deadline = 0;
  if (j == &a->active)
    start_worker(a);
  state_report(a);
}
static void handle(struct authentication *a, unsigned i, char *buf, size_t n) {
  struct request r;
  int fd = a->clients[i].fd;
  if (request_parse(&r, buf, n)) {
    reply_send(fd, "invalid", 400, "invalid_request", NULL);
    return;
  }
  enum role role = a->clients[i].role;
  if (!strcmp(r.op, "credential.bootstrap")) {
    if (role != ADMIN)
      reply_send(fd, r.id, 403, "forbidden", NULL);
    else
      admit(a, i, &r, true);
    return;
  }
  if (!strcmp(r.op, "auth.password")) {
    const char *const keys[] = {"token", "csrf", "current_password", "new_password", "source"};
    char token[65], csrf[65], expected[65], old[MGMT_PASSWORD_MAX+1];
    char next[MGMT_PASSWORD_MAX+1], source[INET6_ADDRSTRLEN], payload[2048], frame[2304];
    int slot = -1, next_length = -1;
    if (role != WEB || !persistent_configuration() ||
        json_keys(&r.json, r.payload, keys, 5) ||
        json_string(&r.json, json_get(&r.json, r.payload, "token"), token, sizeof(token)) != 64 ||
        (slot = session_find(a, token)) < 0) {
      reply_send(fd, r.id, 401, "invalid_session", NULL);
      goto password_done;
    }
    csrf_token(a, &a->sessions[slot], expected);
    if (json_string(&r.json, json_get(&r.json, r.payload, "csrf"), csrf, sizeof(csrf)) != 64 ||
        !secure_equal(csrf, expected, 64)) {
      reply_send(fd, r.id, 403, "csrf_failed", NULL);
      goto password_done;
    }
    next_length = json_string(&r.json, json_get(&r.json, r.payload, "new_password"), next, sizeof(next));
    if (next_length < 12 ||
        json_string(&r.json, json_get(&r.json, r.payload, "current_password"), old, sizeof(old)) <= 0 ||
        json_string(&r.json, json_get(&r.json, r.payload, "source"), source, sizeof(source)) <= 0) {
      reply_send(fd, r.id, 400, "invalid_password", NULL);
      goto password_done;
    }
    struct buffer buffer;
    buffer_init(&buffer, payload, sizeof(payload));
    buffer_printf(&buffer, "{\"password\":"); buffer_string(&buffer, old);
    buffer_printf(&buffer, ",\"source\":"); buffer_string(&buffer, source);
    buffer_printf(&buffer, "}");
    struct request login;
    int length = ipc_request(frame, sizeof(frame), r.id, "auth.login", payload);
    if (buffer.failed || length < 0 || request_parse(&login, frame, (size_t)length)) {
      reply_send(fd, r.id, 400, "invalid_request", NULL);
      goto password_done;
    }
    struct login_job *job = a->active.used ? &a->waiting : &a->active;
    bool occupied = job->used;
    admit(a, i, &login, false);
    if (!occupied && job->used && job->client == (int)i && !strcmp(job->id, r.id)) {
      job->password_change = true;
      job->next_length = (uint32_t)next_length;
      memcpy(job->next_password, next, (size_t)next_length);
      job->session_expires = a->sessions[slot].expires;
    }
password_done:
    explicit_bzero(token, sizeof(token)); explicit_bzero(csrf, sizeof(csrf));
    explicit_bzero(expected, sizeof(expected)); explicit_bzero(old, sizeof(old));
    explicit_bzero(next, sizeof(next)); explicit_bzero(payload, sizeof(payload));
    explicit_bzero(frame, sizeof(frame));
    return;
  }
  if (!strcmp(r.op, "auth.login")) {
    if (role != WEB && role != ADMIN)
      reply_send(fd, r.id, 403, "forbidden", NULL);
    else
      admit(a, i, &r, false);
    return;
  }
  if (role == SUPERVISOR && !strcmp(r.op,"session.quarantine")) {
    char ip[INET6_ADDRSTRLEN];
    unsigned char raw[16];
    const char *const keys[]={"source"};
    if(json_keys(&r.json,r.payload,keys,1) ||
       json_string(&r.json,json_get(&r.json,r.payload,"source"),ip,sizeof(ip))<=0 ||
       inet_pton(strchr(ip,':')?AF_INET6:AF_INET,ip,raw)!=1) {
      reply_send(fd,r.id,400,"invalid_source",NULL);
      return;
    }
    for(unsigned k=0;k<MGMT_SESSIONS;k++){
      struct session *s=&a->sessions[k];
      if(!s->used || strcmp(s->source,ip))continue;
      if(!mgmt_test)syslog(LOG_AUTH|LOG_NOTICE,"router-event web-revoked %s admin quarantine - %s",ip,s->tailnet?"Tailscale":"LAN");
      explicit_bzero(s,sizeof(*s));
    }
    reply_send(fd,r.id,200,NULL,"{}");
    state_report(a);
    return;
  }
  if (role != WEB && role != CONFIG && role != ADMIN &&
      !(role == SUPERVISOR && (!strcmp(r.op,"session.authorize") ||
                              !strcmp(r.op,"session.validate")))) {
    reply_send(fd, r.id, 403, "forbidden", NULL);
    return;
  }
  bool manage=role==WEB && !strcmp(r.op,"auth.sessions");
  bool mutating = manage ||
      !strcmp(r.op, "session.authorize") || !strcmp(r.op, "auth.logout");
  if (strcmp(r.op, "session.validate") && strcmp(r.op, "auth.session") &&
      !mutating) {
    reply_send(fd, r.id, 400, "unknown_operation", NULL);
    return;
  }
  const char *const read_keys[] = {"token"};
  const char *const mutate_keys[] = {"token", "csrf","action","id"};
  char token[65], csrf[65], expected[65], result[768];
  if (json_keys(&r.json, r.payload, mutating ? mutate_keys : read_keys,
                manage ? 4 : mutating ? 2 : 1) ||
      json_string(&r.json, json_get(&r.json, r.payload, "token"), token,
                  sizeof(token)) != 64) {
    reply_send(fd, r.id, 401, "invalid_session", NULL);
    return;
  }
  int slot = session_find(a, token);
  explicit_bzero(token, sizeof(token));
  if (slot < 0) {
    reply_send(fd, r.id, 401, "invalid_session", NULL);
    state_report(a);
    return;
  }
  if (mutating) {
    csrf_token(a, &a->sessions[slot], expected);
    if (json_string(&r.json, json_get(&r.json, r.payload, "csrf"), csrf,
                    sizeof(csrf)) != 64 ||
        !secure_equal(csrf, expected, 64)) {
      explicit_bzero(expected, sizeof(expected));
      reply_send(fd, r.id, 403, "csrf_failed", NULL);
      return;
    }
    explicit_bzero(expected, sizeof(expected));
    explicit_bzero(csrf, sizeof(csrf));
  }
  a->sessions[slot].seen=boottime_ms();
  if (manage) {
    char action[16],id[20],body[2048];
    if (json_string(&r.json,json_get(&r.json,r.payload,"action"),action,sizeof(action))<=0 ||
        json_string(&r.json,json_get(&r.json,r.payload,"id"),id,sizeof(id))<0 ||
        (strcmp(action,"list")&&strcmp(action,"others")&&strcmp(action,"all")&&strcmp(action,"end"))) {
      reply_send(fd,r.id,400,"invalid_request",NULL);return;
    }
    struct buffer b;buffer_init(&b,body,sizeof(body));
    buffer_printf(&b,"{\"sessions\":[");
    unsigned count=0;
    for(int k=0;k<MGMT_SESSIONS;k++){
      struct session *s=&a->sessions[k];
      if(!s->used)continue;
      if(!strcmp(action,"all") || (!strcmp(action,"others")&&k!=slot) ||
         (!strcmp(action,"end")&&!strcmp(id,s->id))) {
        if(!mgmt_test)syslog(LOG_AUTH|LOG_NOTICE,"router-event web-revoked %s admin argon2id - %s",s->source,s->tailnet?"Tailscale":"LAN");
        explicit_bzero(s,sizeof(*s));continue;
      }
      buffer_printf(&b,"%s{\"id\":\"%s\",\"current\":%s,\"source\":",count++?",":"",s->id,k==slot?"true":"false");
      buffer_string(&b,s->source);
      buffer_printf(&b,",\"network\":\"%s\",\"started\":%lld,\"activity\":%lld,\"expires\":%lld}",
        s->tailnet?"Tailscale":"LAN",(long long)s->wall,(long long)s->wall+(s->seen-s->created)/1000LL,
        (long long)s->wall+(s->expires-s->created)/1000LL);
    }
    buffer_printf(&b,"]}");
    reply_send(fd,r.id,200,NULL,body); state_report(a);return;
  }
  if (!strcmp(r.op, "auth.logout")) {
    if(!mgmt_test)syslog(LOG_AUTH|LOG_NOTICE,"router-event web-logout %s admin argon2id - %s",a->sessions[slot].source,a->sessions[slot].tailnet?"Tailscale":"LAN");
    explicit_bzero(&a->sessions[slot], sizeof(a->sessions[slot]));
    reply_send(fd, r.id, 204, NULL, "{}");
    state_report(a);
    return;
  }
  if (session_result(a, slot, NULL, result, sizeof(result)))
    reply_send(fd, r.id, 500, "internal_error", NULL);
  else
    reply_send(fd, r.id, 200, NULL, result);
  explicit_bzero(result, sizeof(result));
  state_report(a);
}
int authd_main(void) {
  static struct authentication a;
  memset(&a, 0, sizeof(a));
  a.running = true;
  a.workfd = -1;
  if (drop_identity(AUTH) || prctl(PR_SET_DUMPABLE, 0) ||
      random_bytes(a.csrf_key, 32))
    return 1;
  a.credentials_fd =
      fixed_open(RUNTIME "/credentials", O_RDONLY | O_DIRECTORY, 0);
  if (a.credentials_fd < 0)
    return 1;
  a.listener = ipc_listen(AUTH);
  if (a.listener < 0)
    return 1;
  credential_cleanup(&a);
  a.provisioned = !credential_load(&a);
  a.ep = epoll_create1(EPOLL_CLOEXEC);
  a.signal = signal_fd();
  a.timer = timer_fd(0);
  if (a.listener < 0 || a.ep < 0 || a.signal < 0 || a.timer < 0)
    return 1;
  epoll_add(a.ep, a.listener, 1, EPOLLIN);
  epoll_add(a.ep, a.signal, 2, EPOLLIN);
  epoll_add(a.ep, a.timer, 3, EPOLLIN);
  for (unsigned i = 0; i < MGMT_IPC_CLIENTS; i++)
    a.clients[i].fd = -1;
  state_report(&a);
  while (a.running) {
    struct epoll_event events[16];
    int count = epoll_wait(a.ep, events, 16, -1);
    if (count < 0 && errno == EINTR)
      continue;
    if (count < 0)
      break;
    for (int e = 0; e < count; e++) {
      uint32_t tag = events[e].data.u32;
      if (tag == 1) {
        for (unsigned k = 0; k < 8; k++) {
          unsigned i;
          for (i = 0; i < MGMT_IPC_CLIENTS && a.clients[i].fd >= 0; i++)
            ;
          if (i == MGMT_IPC_CLIENTS) {
            int excess =
                accept4(a.listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
            close_fd(&excess);
            break;
          }
          if (peer_accept(a.listener, &a.clients[i], 3) < 0)
            break;
          epoll_add(a.ep, a.clients[i].fd, 100 + i, EPOLLIN | EPOLLRDHUP);
        }
        state_report(&a);
      } else if (tag == 2) {
        struct signalfd_siginfo s;
        while (read(a.signal, &s, sizeof(s)) == sizeof(s))
          if (s.ssi_signo != SIGCHLD) {
            unsigned busy = 0;
            for (unsigned k = 0; k < MGMT_IPC_CLIENTS; k++)
              busy += a.clients[k].fd >= 0;
            if (a.active.used || a.waiting.used || session_count(&a) || busy)
              state_report(&a);
            else
              a.running = false;
          }
      } else if (tag == 3) {
        uint64_t v;
        (void)read(a.timer, &v, sizeof(v));
      } else if (tag == 4 && a.workfd >= 0) {
        ssize_t n = recv(a.workfd, &a.active.output, sizeof(a.active.output),
                         MSG_DONTWAIT | MSG_TRUNC);
        if (n == sizeof(a.active.output) &&
            a.active.output.magic == 0x4b444631 && a.active.output.ok <= 1)
          a.active.has_result = true;
        close_fd(&a.workfd);
      } else if (tag >= 100 && tag < 100 + MGMT_IPC_CLIENTS) {
        unsigned i = tag - 100;
        if (a.clients[i].fd < 0)
          continue;
        char buf[MGMT_IPC_MAX + 1];
        int n = ipc_recv(a.clients[i].fd, buf, sizeof(buf));
        if (n == -1)
          client_close(&a, i);
        else if (n > 0) {
          if (a.clients[i].deadline == 0)
            client_close(&a, i);
          else
            handle(&a, i, buf, (size_t)n);
        }
        explicit_bzero(buf, sizeof(buf));
      }
    }
    uint64_t now = boottime_ms();
    if (a.waiting.used && now >= a.waiting.deadline) {
      reply_send(a.clients[a.waiting.client].fd, a.waiting.id, 503,
                 "authentication_unavailable", NULL);
      a.clients[a.waiting.client].deadline = now + 1000;
      explicit_bzero(&a.waiting, sizeof(a.waiting));
      state_report(&a);
    }
    if (a.active.used && a.worker > 0 && now >= a.active.deadline) {
      a.active.timed_out = true;
      a.active.deadline = UINT64_MAX;
      kill(a.worker, SIGKILL);
    }
    if (a.worker > 0) {
      int status;
      pid_t p = waitpid(a.worker, &status, WNOHANG);
      if (p == a.worker) {
        /* Reap BEFORE releasing the active slot or admitting its successor. */
        if (a.workfd >= 0) {
          ssize_t n = recv(a.workfd, &a.active.output, sizeof(a.active.output),
                           MSG_DONTWAIT | MSG_TRUNC);
          if (n == sizeof(a.active.output) &&
              a.active.output.magic == 0x4b444631 && a.active.output.ok <= 1)
            a.active.has_result = true;
          close_fd(&a.workfd);
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status))
          a.active.has_result = false;
        a.worker = 0;
        if (a.active.password_change && !a.active.generate &&
            a.active.has_result && a.active.output.ok && !a.active.cancelled &&
            !a.active.timed_out && now < a.active.session_expires) {
          a.active.generate = true;
          a.active.input.generate = 1;
          a.active.input.length = a.active.next_length;
          memcpy(a.active.input.password, a.active.next_password, a.active.next_length);
          explicit_bzero(a.active.next_password, sizeof(a.active.next_password));
          a.active.has_result = false;
          explicit_bzero(&a.active.output, sizeof(a.active.output));
          if (random_bytes(a.active.input.salt, sizeof(a.active.input.salt)))
            a.active.timed_out = true;
          else {
            start_worker(&a);
            continue;
          }
        }
        finish_job(&a, &a.active);
        int c = a.active.client;
        if (c >= 0 && c < MGMT_IPC_CLIENTS && a.clients[c].fd >= 0 &&
            a.clients[c].generation == a.active.generation)
          a.clients[c].deadline = now + 1000;
        explicit_bzero(&a.active, sizeof(a.active));
        promote(&a);
        state_report(&a);
      }
    }
    bool expired = false;
    for (unsigned i = 0; i < MGMT_SESSIONS; i++)
      if (a.sessions[i].used && now >= a.sessions[i].expires) {
        if(!mgmt_test)syslog(LOG_AUTH|LOG_NOTICE,"router-event web-expired %s admin argon2id - %s",a.sessions[i].source,a.sessions[i].tailnet?"Tailscale":"LAN");
        explicit_bzero(&a.sessions[i], sizeof(a.sessions[i]));
        expired = true;
      }
    if (expired)
      state_report(&a);
    for (unsigned i = 0; i < MGMT_IPC_CLIENTS; i++)
      if (a.clients[i].fd >= 0 && a.clients[i].deadline &&
          now >= a.clients[i].deadline)
        client_close(&a, i);
    uint64_t next = UINT64_MAX;
    if (a.active.used && a.active.deadline < next)
      next = a.active.deadline;
    if (a.waiting.used && a.waiting.deadline < next)
      next = a.waiting.deadline;
    for (unsigned i = 0; i < MGMT_SESSIONS; i++)
      if (a.sessions[i].used && a.sessions[i].expires < next)
        next = a.sessions[i].expires;
    for (unsigned i = 0; i < MGMT_IPC_CLIENTS; i++)
      if (a.clients[i].fd >= 0 && a.clients[i].deadline &&
          a.clients[i].deadline < next)
        next = a.clients[i].deadline;
    if (timer_arm(a.timer, next))
      a.running = false;
  }
  if (a.worker > 0) {
    kill(a.worker, SIGKILL);
    while (waitpid(a.worker, NULL, 0) < 0 && errno == EINTR)
      ;
  }
  explicit_bzero(&a, sizeof(a));
  return 0;
}
