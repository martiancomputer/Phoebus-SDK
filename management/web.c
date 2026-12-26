/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "common.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

enum endpoint {
  PAGE,
  JS,
  CSS,
  LOGIN,
  SESSION,
  LOGOUT,
  PASSWORD,
  SUMMARY,
  CAPABILITIES,
  INTERFACES,
  SNAPSHOT,
  STREAM,
  CONFIG_GET,
  PREPARE,
  TX_STATUS,
  APPLY,
  CONFIRM,
  ROLLBACK,
  MONITOR_JS,
  ADMIN_JS,
  LOGIN_CSS,
  UI_STATE,
  WIFI_APPLY,
  WIFI_STATUS,
  WIFI_CONFIRM,
  WIFI_REVERT,
  TS_STATUS,
  TS_LOGIN,
  TS_LOGOUT,
  TS_STOP,
  SETTINGS_READ,
  SETTINGS_APPLY,
  SETTINGS_STATUS,
  SETTINGS_CONFIRM,
  SETTINGS_REVERT,
  TERMINAL_OPEN,
  TERMINAL_READ,
  TERMINAL_WRITE,
  TERMINAL_RESIZE,
  TERMINAL_CLOSE,
  DIAGNOSTIC,
  SESSION_CONTROL,
  NOT_FOUND
};
enum backend_stage {
  NONE,
  ENSURING,
  AUTH_LOGIN,
  AUTH_SESSION,
  AUTH_VALIDATION,
  AUTH_LOGOUT,
  STATS_READ,
  CONFIG_READ,
  SUBSCRIBE
};
struct frame {
  char data[MGMT_IPC_MAX + 1024];
  size_t length, offset;
};
struct http_client {
  int fd, backend, check, asset;
  size_t asset_remaining;
  SSL *ssl;
  uint32_t generation;
  bool handshake, headers, handled, closing, stream, reserved, needs_retry;
  uint64_t deadline, expires, backend_deadline, retry_at, started;
  char *input;
  size_t input_capacity;
  size_t received, body_offset, body_length;
  bool cross_site, remote, admitted, accepts_gzip;
  char authority[96];
  const char *parse_error;
  char method[12], path[192], host[96], origin[96], sid[65], csrf[65],
      ifmatch[96], idem[96], source[INET6_ADDRSTRLEN], type[80], id[33];
  enum endpoint endpoint;
  enum role target;
  enum backend_stage stage, resume;
  char operation[48], payload[MGMT_IPC_MAX-512], pending_sample[8192];
  char wifi_data[12288];
  size_t pending_length;
  struct frame *output;
  unsigned head, count;
  unsigned response_status;
};
struct web {
  int ep, listener, signal, timer;
  SSL_CTX *tls;
  bool running;
  char origin[96], host[96];
  uint32_t generation;
  struct http_client clients[MGMT_HTTP_CLIENTS];
};
#include "access.h"
#include "admission.h"
#include "web-budget.h"
static int web_watch(struct web *w, int fd, unsigned tag, uint32_t generation,
                     uint32_t events, bool add) {
  struct epoll_event e = {.events = events,
                          .data.u64 = ((uint64_t)tag << 32) | generation};
  return epoll_ctl(w->ep, add ? EPOLL_CTL_ADD : EPOLL_CTL_MOD, fd, &e);
}
static unsigned active_clients(struct web *w) {
  unsigned n = 0;
  for (unsigned i = 0; i < MGMT_HTTP_CLIENTS; i++)
    n += w->clients[i].fd >= 0;
  return n;
}
static void http_close(struct web *w, unsigned i) {
  struct http_client *c = &w->clients[i];
  if (c->fd < 0)
    return;
  close_fd(&c->backend);
  close_fd(&c->check);
  close_fd(&c->asset);
  SSL_free(c->ssl);
  close_fd(&c->fd);
  if (c->input) {
    explicit_bzero(c->input,c->input_capacity);
    free(c->input);
  }
  if(c->output){explicit_bzero(c->output,MGMT_SSE_QUEUE*sizeof(*c->output));free(c->output);}
  explicit_bzero(c, sizeof(*c));
  c->fd = c->backend = c->check = c->asset = -1;
  activity(active_clients(w), 0, 0);
}
static bool enqueue(struct http_client *c, const char *body, size_t n) {
  if (c->count == MGMT_SSE_QUEUE || n > sizeof(c->output[0].data))
    return false;
  if(!c->output){c->output=calloc(MGMT_SSE_QUEUE,sizeof(*c->output));if(!c->output)return false;}
  struct frame *f = &c->output[(c->head + c->count) % MGMT_SSE_QUEUE];
  memcpy(f->data, body, n);
  f->length = n;
  f->offset = 0;
  c->count++;
  return true;
}
static const char *reason(unsigned s) {
  switch (s) {
  case 200:
    return "OK";
  case 201:
    return "Created";
  case 202:
    return "Accepted";
  case 204:
    return "No Content";
  case 400:
    return "Bad Request";
  case 401:
    return "Unauthorized";
  case 403:
    return "Forbidden";
  case 404:
    return "Not Found";
  case 405:
    return "Method Not Allowed";
  case 409:
    return "Conflict";
  case 413:
    return "Content Too Large";
  case 422:
    return "Unprocessable Content";
  case 429:
    return "Too Many Requests";
  case 503:
    return "Service Unavailable";
  case 504:
    return "Gateway Timeout";
  default:
    return "Internal Server Error";
  }
}
static void response(struct web *w, unsigned i, unsigned status,
                     const char *type, const char *body, size_t len,
                     const char *extra) {
  struct http_client *c = &w->clients[i];
  if(status>=400 && !budget_charge(c->source,c->remote,ERROR_PAGE,len+512)){http_close(w,i);return;}
  char packet[MGMT_IPC_MAX + 1024];
  struct buffer b;
  buffer_init(&b, packet, sizeof(packet));
  buffer_printf(
      &b,
      "HTTP/1.1 %u %s\r\nContent-Type: %s\r\nContent-Length: "
      "%zu\r\nConnection: close\r\nCache-Control: "
      "no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: "
      "no-referrer\r\nContent-Security-Policy: default-src 'self'; object-src "
      "'none'; base-uri 'none'; frame-ancestors 'none'; style-src 'self' 'unsafe-inline'\r\nServer-Timing: "
      "mgmt;dur=%llu\r\n%s\r\n",
      status, reason(status), type, len,
      (unsigned long long)(boottime_ms() - c->started), extra ? extra : "");
  if (b.failed || len > sizeof(packet) - b.used) {
    http_close(w, i);
    return;
  }
  memcpy(packet + b.used, body, len);
  b.used += len;
  if (!enqueue(c, packet, b.used)) {
    http_close(w, i);
    return;
  }
  c->closing = true;
  c->response_status = status;
  explicit_bzero(c->input, c->input_capacity);
  explicit_bzero(c->payload, sizeof(c->payload));
  c->deadline = boottime_ms() + 5000;
  close_fd(&c->backend);
  close_fd(&c->check);
  web_watch(w, c->fd, 100 + i, c->generation, EPOLLIN | EPOLLOUT | EPOLLRDHUP,
            false);
  safe_log_request("webd", c->id, "http_response", status,
                   boottime_ms() - c->started);
}
static void error_response(struct web *w, unsigned i, unsigned status,
                           const char *code, const char *extra) {
  struct http_client *c = &w->clients[i];
  safe_log_request("webd", c->id, code, status, 0);
  char body[512];
  struct buffer b;
  buffer_init(&b, body, sizeof(body));
  buffer_printf(&b, "{\"error\":{\"code\":");
  buffer_string(&b, code);
  buffer_printf(&b,
                ",\"message\":\"Request rejected or service "
                "unavailable\",\"request_id\":\"%s\"}}",
                c->id);
  response(w, i, status, "application/json; charset=utf-8", body, b.used,
           extra);
}
static enum endpoint route(const char *path) {
  if (!strcmp(path,"/api/v1/terminal/open")) return TERMINAL_OPEN;
  if (!strcmp(path,"/api/v1/terminal/read")) return TERMINAL_READ;
  if (!strcmp(path,"/api/v1/terminal/write")) return TERMINAL_WRITE;
  if (!strcmp(path,"/api/v1/terminal/resize")) return TERMINAL_RESIZE;
  if (!strcmp(path,"/api/v1/terminal/close")) return TERMINAL_CLOSE;
  if (!strcmp(path,"/api/v1/auth/sessions")) return SESSION_CONTROL;
  if (!strcmp(path,"/api/v1/diagnostic")) return DIAGNOSTIC;
  if (!strcmp(path,"/api/v1/settings/read")) return SETTINGS_READ;
  if (!strcmp(path,"/api/v1/settings/apply")) return SETTINGS_APPLY;
  if (!strcmp(path,"/api/v1/settings/transaction")) return SETTINGS_STATUS;
  if (!strcmp(path,"/api/v1/settings/confirm")) return SETTINGS_CONFIRM;
  if (!strcmp(path,"/api/v1/settings/revert")) return SETTINGS_REVERT;
  if (!strcmp(path,"/api/v1/tailscale")) return TS_STATUS;
  if (!strcmp(path,"/api/v1/tailscale/login")) return TS_LOGIN;
  if (!strcmp(path,"/api/v1/tailscale/logout")) return TS_LOGOUT;
  if (!strcmp(path,"/api/v1/tailscale/stop")) return TS_STOP;
  if (!strcmp(path,"/api/v1/wifi/ssid")) return WIFI_APPLY;
  if (!strcmp(path,"/api/v1/wifi/transaction")) return WIFI_STATUS;
  if (!strcmp(path,"/api/v1/wifi/confirm")) return WIFI_CONFIRM;
  if (!strcmp(path,"/api/v1/wifi/revert")) return WIFI_REVERT;
  if (!strcmp(path, "/monitor.js")) return MONITOR_JS;
  if (!strcmp(path, "/admin.js")) return ADMIN_JS;
  if (!strcmp(path, "/login.css")) return LOGIN_CSS;
  if (!strcmp(path, "/api/v1/ui/state")) return UI_STATE;
  if (!strcmp(path, "/api/v1/session")) return SESSION;
  if (!strcmp(path, "/api/v1/capabilities")) return CAPABILITIES;
  if (!strcmp(path, "/api/v1/overview")) return SUMMARY;
  if (!strcmp(path, "/api/v1/interfaces")) return INTERFACES;
  if (!strcmp(path, "/api/v1/telemetry/events")) return STREAM;
  const char *const paths[] = {"/",
                               "/app.js",
                               "/style.css",
                               "/api/v1/auth/login",
                               "/api/v1/auth/session",
                               "/api/v1/auth/logout",
                               "/api/v1/auth/password",
                               "/api/v1/system/summary",
                               "/api/v1/system/capabilities",
                               "/api/v1/network/interfaces",
                               "/api/v1/telemetry/snapshot",
                               "/api/v1/telemetry/stream",
                               "/api/v1/config",
                               "/api/v1/config/transactions"};
  for (unsigned i = 0; i < sizeof(paths) / sizeof(paths[0]); i++)
    if (!strcmp(path, paths[i]))
      return (enum endpoint)i;
  const char *prefix = "/api/v1/config/transactions/";
  if (strncmp(path, prefix, strlen(prefix)))
    return NOT_FOUND;
  const char *p = path + strlen(prefix), *start = p;
  if (strncmp(p, "tx_", 3))
    return NOT_FOUND;
  while (*p && *p != '/') {
    if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-')
      return NOT_FOUND;
    p++;
  }
  if (p - start > 64 || p - start < 4)
    return NOT_FOUND;
  if (!*p)
    return TX_STATUS;
  if (!strcmp(p, "/apply"))
    return APPLY;
  if (!strcmp(p, "/confirm"))
    return CONFIRM;
  if (!strcmp(p, "/rollback"))
    return ROLLBACK;
  return NOT_FOUND;
}
static bool header_value(char *dst, size_t cap, const char *s) {
  size_t n = strlen(s);
  while (n && (s[n - 1] == ' ' || s[n - 1] == '\t'))
    n--;
  if (n >= cap)
    return false;
  memcpy(dst, s, n);
  dst[n] = 0;
  return true;
}
static bool session_cookie_value(char output[65], const char *value) {
  if (!header_value(output, 65, value) || strlen(output) != 64)
    return false;
  for (unsigned i = 0; i < 64; i++)
    if (!isxdigit((unsigned char)output[i]))
      return false;
  return true;
}

static void session_cookie(struct http_client *client, char *cookies) {
  char legacy[65] = "", scoped[65] = "";
  bool legacy_seen = false, legacy_invalid = false;
  bool scoped_seen = false, scoped_invalid = false;
  char *save;
  for (char *entry = strtok_r(cookies, ";", &save); entry;
       entry = strtok_r(NULL, ";", &save)) {
    while (*entry == ' ' || *entry == '\t')
      entry++;
    if (!strncmp(entry, "mgmt_sid=", 9)) {
      if (scoped_seen || !session_cookie_value(scoped, entry + 9))
        scoped_invalid = true;
      scoped_seen = true;
    } else if (!strncmp(entry, "sid=", 4)) {
      if (legacy_seen || !session_cookie_value(legacy, entry + 4))
        legacy_invalid = true;
      legacy_seen = true;
    }
  }
  /* Authentication values cannot invalidate the public HTML or login route.
   * A scoped cookie always takes precedence over compatibility cookies. */
  client->sid[0] = 0;
  if (scoped_seen && !scoped_invalid)
    memcpy(client->sid, scoped, sizeof(scoped));
  else if (!scoped_seen && legacy_seen && !legacy_invalid)
    memcpy(client->sid, legacy, sizeof(legacy));
  explicit_bzero(legacy, sizeof(legacy));
  explicit_bzero(scoped, sizeof(scoped));
}

/* Use the prebuilt variant only on explicit, unambiguous gzip opt-in.
 * Weighted gzip, duplicate values and wildcards keep the identity fallback. */
static bool accepts_gzip(const char *value) {
  bool found = false;
  while (*value) {
    value += strspn(value, " \t");
    size_t len = strcspn(value, ",; \t");
    const char *end = value + len;
    end += strspn(end, " \t");
    if (len == 4 && !strncasecmp(value, "gzip", 4)) {
      if (found || (*end && *end != ',')) return false;
      found = true;
    }
    value = strchr(end, ',');
    if (!value) break;
    value++;
  }
  return found;
}
static int parse_headers(struct http_client *c, size_t end) {
  c->parse_error = "invalid_request_line";
  char *first = strstr(c->input, "\r\n");
  if (!first)
    return -1;
  *first = 0;
  char version[16], extra;
  int used = 0;
  if (sscanf(c->input, "%11s %191s %15s%n%c", c->method, c->path, version,
             &used, &extra) != 3 ||
      strcmp(version, "HTTP/1.1") || c->path[0] != '/')
    return -1;
  bool host = false, length = false, type = false, origin = false,
       cookie = false, csrf = false, match = false, idem = false, encoding = false;
  char *p = first + 2, *limit = c->input + end - 2;
  while (p < limit && *p) {
    c->parse_error = "invalid_header_line";
    char *next = strstr(p, "\r\n");
    if (!next)
      return -1;
    *next = 0;
    char *colon = strchr(p, ':');
    if (!colon || colon == p)
      return -1;
    *colon = 0;
    c->parse_error = "invalid_header_name";
    for (char *k = p; *k; k++)
      if (!isalnum((unsigned char)*k) && !strchr("!#$%&'*+-.^_`|~", *k))
        return -1;
    char *v = colon + 1;
    while (*v == ' ' || *v == '\t')
      v++;
    c->parse_error = "invalid_header_value";
    for (char *k = v; *k; k++)
      if ((unsigned char)*k < 32 && *k != '\t')
        return -1;
    if (!strcasecmp(p, "Host")) {
      c->parse_error = "invalid_host_header";
      if (host || !header_value(c->host, sizeof(c->host), v))
        return -1;
      host = true;
    } else if (!strcasecmp(p, "Accept-Encoding")) {
      c->accepts_gzip = !encoding && accepts_gzip(v);
      encoding = true;
    } else if (!strcasecmp(p, "Content-Length")) {
      c->parse_error = "invalid_content_length";
      if (length || !*v)
        return -1;
      length = true;
      size_t n = 0;
      for (char *k = v; *k; k++) {
        if (*k < '0' || *k > '9')
          return -1;
        if (n > MGMT_BODY_MAX / 10)
          return -2;
        n = n * 10 + (unsigned)(*k - '0');
        if (n > MGMT_BODY_MAX)
          return -2;
      }
      c->body_length = n;
    } else if (!strcasecmp(p, "Transfer-Encoding") || !strcasecmp(p, "Expect")) {
      c->parse_error = "unsupported_request_framing";
      return -1;
    }
    else if (!strcasecmp(p, "Content-Type")) {
      c->parse_error = "invalid_content_type_header";
      if (type || !header_value(c->type, sizeof(c->type), v))
        return -1;
      type = true;
    } else if (!strcasecmp(p, "Origin")) {
      c->parse_error = "invalid_origin_header";
      if (origin || !header_value(c->origin, sizeof(c->origin), v))
        return -1;
      origin = true;
    } else if (!strcasecmp(p, "X-CSRF-Token")) {
      c->parse_error = "invalid_csrf_header";
      if (csrf || !header_value(c->csrf, sizeof(c->csrf), v))
        return -1;
      csrf = true;
    } else if (!strcasecmp(p, "If-Match")) {
      c->parse_error = "invalid_revision_header";
      if (match || !header_value(c->ifmatch, sizeof(c->ifmatch), v))
        return -1;
      match = true;
    } else if (!strcasecmp(p, "Idempotency-Key")) {
      c->parse_error = "invalid_idempotency_header";
      if (idem || !header_value(c->idem, sizeof(c->idem), v))
        return -1;
      idem = true;
    } else if (!strcasecmp(p, "Sec-Fetch-Site")) {
      if (!strcmp(v, "cross-site"))
        c->cross_site = true;
    }
    else if (!strcasecmp(p, "Cookie")) {
      c->parse_error = "duplicate_cookie_header";
      if (cookie)
        return -1;
      cookie = true;
      session_cookie(c, v);
    }
    p = next + 2;
  }
  if (!host) {
    c->parse_error = "missing_host_header";
    return -1;
  }
  c->headers = true;
  c->body_offset = end;
  c->endpoint = route(c->path);
  if ((c->endpoint == LOGIN || c->endpoint == PASSWORD) &&
      c->body_length > MGMT_AUTH_BODY_MAX)
    return -2;
  return 0;
}
static bool begin_backend(struct web *w, unsigned i, enum role target,
                          const char *operation, const char *payload,
                          enum backend_stage stage) {
  struct http_client *c = &w->clients[i];
  c->target = target;
  c->resume = stage;
  snprintf(c->operation, sizeof(c->operation), "%s", operation);
  if (strlen(payload) >= sizeof(c->payload))
    return false;
  memcpy(c->payload, payload, strlen(payload) + 1);
  c->backend = ipc_connect(target);
  if (c->backend < 0) {
    c->backend = ipc_connect(SUPERVISOR);
    if (c->backend < 0)
      return false;
    char request[512], value[64];
    snprintf(value, sizeof(value), "{\"service\":\"%s\"}", role_names[target]);
    int n =
        ipc_request(request, sizeof(request), c->id, "service.ensure", value);
    if (n < 0 || send(c->backend, request, (size_t)n,
                      MSG_DONTWAIT | MSG_NOSIGNAL) != n) {
      close_fd(&c->backend);
      return false;
    }
    c->stage = ENSURING;
  } else {
    char request[4096];
    int n = ipc_request(request, sizeof(request), c->id, operation, payload);
    if (n < 0 || send(c->backend, request, (size_t)n,
                      MSG_DONTWAIT | MSG_NOSIGNAL) != n) {
      explicit_bzero(request, sizeof(request));
      close_fd(&c->backend);
      return false;
    }
    explicit_bzero(request, sizeof(request));
    explicit_bzero(c->payload, sizeof(c->payload));
    c->stage = stage;
  }
  return web_watch(w, c->backend, 200 + i, c->generation, EPOLLIN | EPOLLRDHUP,
                   true) == 0;
}
static bool retry_backend(struct web *w, unsigned i) {
  struct http_client *c = &w->clients[i];
  c->backend = ipc_connect(c->target);
  if (c->backend < 0) {
    c->retry_at = boottime_ms() + 25;
    return true;
  }
  char request[4096];
  int n =
      ipc_request(request, sizeof(request), c->id, c->operation, c->payload);
  if (n < 0 ||
      send(c->backend, request, (size_t)n, MSG_DONTWAIT | MSG_NOSIGNAL) != n) {
    explicit_bzero(request, sizeof(request));
    return false;
  }
  explicit_bzero(request, sizeof(request));
  explicit_bzero(c->payload, sizeof(c->payload));
  c->stage = c->resume;
  c->needs_retry = false;
  return web_watch(w, c->backend, 200 + i, c->generation, EPOLLIN | EPOLLRDHUP,
                   true) == 0;
}
static bool auth_payload(struct http_client *c, char *out, size_t cap,
                         bool mutation) {
  struct buffer b;
  buffer_init(&b, out, cap);
  buffer_printf(&b, "{\"token\":");
  buffer_string(&b, c->sid);
  if (mutation) {
    buffer_printf(&b, ",\"csrf\":");
    buffer_string(&b, c->csrf);
  }
  buffer_printf(&b, "}");
  return !b.failed;
}
/* Signed XPKG UI assets must form a complete bundle in one immutable package.
 * Resolve only the fixed asset names and reject symlinks outside that store.
 */
static int package_ui_asset(const char *name, char selected[1280]) {
  char generation[128], verified[128], current[768];
  path_name(current, sizeof(current), "/run/rpk/current");
  ssize_t length = readlink(current, generation, sizeof(generation)-1);
  if (length <= 0) return -1;
  generation[length] = 0;
  int marker = fixed_open("/run/xpkg/ui-generation", O_RDONLY | O_NONBLOCK, 0);
  struct stat marker_stat;
  if (marker < 0) return -1;
  ssize_t bytes = read(marker, verified, sizeof(verified)-1);
  bool trusted = !fstat(marker, &marker_stat) && S_ISREG(marker_stat.st_mode) &&
    marker_stat.st_uid == (mgmt_test ? geteuid() : 0) && !(marker_stat.st_mode & 0022);
  close(marker);
  if (!trusted || bytes != length+1 || verified[bytes-1] != '\n' ||
      memcmp(verified, generation, (size_t)length)) return -1;
  static const char *const assets[] = {
    "index.html", "app.js", "monitor.js", "admin.js", "style.css", "login.css"
  };
  char projected[768], prefix[768], directory[1024] = "";
  path_name(prefix, sizeof(prefix), "/run/rpk/store/");
  size_t prefix_size = strlen(prefix);
  for (unsigned i = 0; i < sizeof(assets) / sizeof(assets[0]); i++) {
    char relative[128], suffix[160];
    snprintf(relative, sizeof(relative), "/run/rpk/share/router-mgmt/%s", assets[i]);
    path_name(projected, sizeof(projected), relative);
    char *resolved = realpath(projected, NULL);
    if (!resolved) return -1;
    struct stat st;
    snprintf(suffix, sizeof(suffix), "/usr/local/share/router-mgmt/%s", assets[i]);
    bool valid = !strncmp(resolved, prefix, prefix_size) && strlen(resolved) > prefix_size + 64 &&
      strspn(resolved + prefix_size, "0123456789abcdef") == 64 &&
      !strcmp(resolved + prefix_size + 64, suffix) &&
      !stat(resolved, &st) && S_ISREG(st.st_mode) &&
      st.st_uid == (mgmt_test ? geteuid() : 0) && !(st.st_mode & 0022) &&
      st.st_size > 0 && st.st_size <= 300 * 1024;
    if (valid && !i) {
      int n = snprintf(directory, sizeof(directory), "%.*s/usr/local/share/router-mgmt/",
                       (int)(prefix_size + 64), resolved);
      valid = n > 0 && (size_t)n < sizeof(directory);
    }
    char expected[1280];
    snprintf(expected, sizeof(expected), "%s%s", directory, assets[i]);
    valid = valid && !strcmp(resolved, expected);
    if (valid && !strcmp(name, assets[i])) snprintf(selected, 1280, "%s", resolved);
    free(resolved);
    if (!valid) return -1;
  }
  return *selected ? open(selected, O_RDONLY | O_CLOEXEC | O_NOFOLLOW) : -1;
}
static void static_response(struct web *w, unsigned i) {
  struct http_client *c = &w->clients[i];
  const char *name = c->endpoint == PAGE ? "index.html"
                     : c->endpoint == JS ? "app.js"
                     : c->endpoint == MONITOR_JS ? "monitor.js"
                     : c->endpoint == ADMIN_JS ? "admin.js"
                     : c->endpoint == LOGIN_CSS ? "login.css" : "style.css";
  char selected[1280] = "";
  c->asset = package_ui_asset(name, selected);
  if (c->asset < 0) {
    char path[96];
    snprintf(path, sizeof(path), "/usr/share/router-mgmt/%s", name);
    path_name(selected, sizeof(selected), path);
    c->asset = open(selected, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  }
  struct stat st;
  if (c->asset < 0 || fstat(c->asset, &st) || !S_ISREG(st.st_mode) ||
      st.st_size < 1 || st.st_size > 300*1024) {
    close_fd(&c->asset);
    error_response(w, i, 503, "assets_unavailable", NULL);
    return;
  }
  /* Never mix an older signed package with a built-in compressed asset. */
  bool gzip = false;
  if (c->accepts_gzip) {
    char variant[sizeof(selected) + 3];
    snprintf(variant, sizeof(variant), "%s.gz", selected);
    int fd = open(variant, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    struct stat packed;
    if (fd >= 0 && !fstat(fd, &packed) && S_ISREG(packed.st_mode) &&
        packed.st_uid == (mgmt_test ? geteuid() : 0) && !(packed.st_mode & 0022) &&
        packed.st_size > 0 && packed.st_size < st.st_size) {
      close_fd(&c->asset);
      c->asset = fd;
      st = packed;
      gzip = true;
    } else {
      close_fd(&fd);
    }
  }
  char header[1024];
  const char *type = c->endpoint == PAGE ? "text/html" :
    (c->endpoint == CSS || c->endpoint == LOGIN_CSS) ? "text/css" : "text/javascript";
  int n = snprintf(header,sizeof(header),
    "HTTP/1.1 200 OK\r\nContent-Type: %s; charset=utf-8\r\nContent-Length: %zu\r\n"
    "Vary: Accept-Encoding\r\n%sConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
    "Referrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; "
    "script-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'\r\n\r\n",type,(size_t)st.st_size,
    gzip ? "Content-Encoding: gzip\r\n" : "");
  if (n < 0 || (size_t)n >= sizeof(header) || !enqueue(c,header,(size_t)n)) {
    http_close(w,i); return;
  }
  c->asset_remaining = (size_t)st.st_size;
  c->closing = true;
  c->response_status = 200;
  c->deadline = boottime_ms()+15000;
  web_watch(w,c->fd,100+i,c->generation,EPOLLIN|EPOLLOUT|EPOLLRDHUP,false);
}
static void handle_http(struct web *w, unsigned i) {
  struct http_client *c = &w->clients[i];
  c->handled = true;
  c->started = boottime_ms();
  c->deadline = c->started + (c->endpoint == LOGIN ? 26000 :
      c->endpoint == PASSWORD ? (MGMT_QUEUE_SECONDS + 2 * MGMT_KDF_SECONDS + 2) * 1000u :
      c->endpoint >= WIFI_APPLY && c->endpoint <= DIAGNOSTIC ? 5000 : 3000);
  if (strcmp(c->host, c->remote?c->authority:w->host)) {
    error_response(w, i, 400, "invalid_host", NULL);
    return;
  }
  if (c->endpoint == NOT_FOUND) {
    error_response(w, i, 404, "not_found", NULL);
    return;
  }
  const char *method = c->endpoint == SESSION_CONTROL || c->endpoint == LOGIN || c->endpoint == LOGOUT ||
                               c->endpoint == WIFI_APPLY || c->endpoint == WIFI_CONFIRM || c->endpoint == WIFI_REVERT ||
                               c->endpoint == TS_LOGIN || c->endpoint == TS_LOGOUT || c->endpoint == TS_STOP ||
                               (c->endpoint>=TERMINAL_OPEN&&c->endpoint<=DIAGNOSTIC) || c->endpoint == SETTINGS_READ || c->endpoint == SETTINGS_APPLY || c->endpoint == SETTINGS_CONFIRM || c->endpoint == SETTINGS_REVERT ||
                               c->endpoint == PREPARE || c->endpoint == APPLY ||
                               c->endpoint == CONFIRM || c->endpoint == ROLLBACK
                           ? "POST"
                       : c->endpoint == PASSWORD ? "PUT"
                                                 : "GET";
  if (strcmp(method, c->method)) {
    char allow[32];
    snprintf(allow, sizeof(allow), "Allow: %s\r\n", method);
    error_response(w, i, 405, "method_not_allowed", allow);
    return;
  }
  bool mutation = strcmp(method, "GET") != 0;
  if (mutation && (c->remote ? (strncmp(c->origin,"https://",8)||strcmp(c->origin+8,c->authority)) : strcmp(c->origin, w->origin))) {
    error_response(w, i, 403, "origin_failed", NULL);
    return;
  }
  if (!mutation && c->body_length) {
    error_response(w, i, 400, "unexpected_body", NULL);
    return;
  }
  if (c->endpoint <= CSS || c->endpoint == MONITOR_JS ||
      c->endpoint == ADMIN_JS || c->endpoint == LOGIN_CSS) {
    static_response(w, i);
    return;
  }
  if (c->cross_site) {
    error_response(w, i, 403, "cross_site_request", NULL);
    return;
  }
  if (c->body_length && strncasecmp(c->type, "application/json", 16)) {
    error_response(w, i, 400, "invalid_content_type", NULL);
    return;
  }
  if (c->body_length && c->type[16] && strncmp(c->type + 16, ";", 1)) {
    error_response(w, i, 400, "invalid_content_type", NULL);
    return;
  }
  struct json j;
  if (c->body_length &&
      json_parse(&j, c->input + c->body_offset, c->body_length)) {
    error_response(w, i, 400, "invalid_request", NULL);
    return;
  }
  if((c->endpoint>=SETTINGS_READ&&c->endpoint<=SETTINGS_REVERT)||(c->endpoint>=TERMINAL_OPEN&&c->endpoint<=DIAGNOSTIC)) {
    if(c->endpoint==SETTINGS_STATUS)strcpy(c->wifi_data,"{}");
    else {
      if(!c->body_length||c->body_length>=sizeof(c->wifi_data)) {
        error_response(w,i,413,"invalid_settings_request",NULL);return;
      }
      memcpy(c->wifi_data,c->input+c->body_offset,c->body_length);c->wifi_data[c->body_length]=0;
    }
  } else if(c->endpoint==WIFI_APPLY||c->endpoint==WIFI_CONFIRM||c->endpoint==WIFI_REVERT) {
    const char *const apply_keys[]={"revision","idempotency_key","ssid2","ssid5"};
    const char *const finish_keys[]={"transaction_id"};
    if(!c->body_length||c->body_length>=sizeof(c->wifi_data)||
       json_keys(&j,0,c->endpoint==WIFI_APPLY?apply_keys:finish_keys,c->endpoint==WIFI_APPLY?4:1)) {
      error_response(w,i,400,"invalid_wifi_request",NULL);return;
    }
    memcpy(c->wifi_data,c->input+c->body_offset,c->body_length);c->wifi_data[c->body_length]=0;
  } else if(c->endpoint==WIFI_STATUS || (c->endpoint>=TS_STATUS&&c->endpoint<=TS_STOP)) {
    if(c->body_length&&json_keys(&j,0,NULL,0)){error_response(w,i,400,"invalid_request",NULL);return;}
    strcpy(c->wifi_data,"{}");
  }
  char payload[2048];
  struct buffer b;
  buffer_init(&b, payload, sizeof(payload));
  if(c->endpoint==SESSION_CONTROL) {
    const char *const keys[]={"action","id"};
    char action[16],id[20];
    if(!c->body_length||json_keys(&j,0,keys,2)||
       json_string(&j,json_get(&j,0,"action"),action,sizeof(action))<=0||
       json_string(&j,json_get(&j,0,"id"),id,sizeof(id))<0){
      error_response(w,i,400,"invalid_request",NULL);return;
    }
    buffer_printf(&b,"{\"token\":");buffer_string(&b,c->sid);
    buffer_printf(&b,",\"csrf\":");buffer_string(&b,c->csrf);
    buffer_printf(&b,",\"action\":");buffer_string(&b,action);
    buffer_printf(&b,",\"id\":");buffer_string(&b,id);buffer_printf(&b,"}");
    if(b.failed||!begin_backend(w,i,AUTH,"auth.sessions",payload,CONFIG_READ))
      error_response(w,i,503,"authentication_unavailable",NULL);
    return;
  }
  if (c->endpoint == LOGIN) {
    const char *const keys[] = {"password"};
    char password[MGMT_PASSWORD_MAX + 1];
    int length = -1;
    if (c->body_length && !json_keys(&j, 0, keys, 1))
      length = json_string(&j, json_get(&j, 0, "password"), password,
                           sizeof(password));
    if (length <= 0) {
      explicit_bzero(password, sizeof(password));
      error_response(w, i, length == -2 ? 413 : 400, "invalid_password", NULL);
      return;
    }
    buffer_printf(&b, "{\"password\":");
    buffer_string(&b, password);
    buffer_printf(&b, ",\"source\":");
    char observed[64];
    snprintf(observed,sizeof(observed),"%s%s",c->remote?"ts/":"",c->source);
    buffer_string(&b, observed);
    buffer_printf(&b, "}");
    explicit_bzero(password, sizeof(password));
    if (b.failed ||
        !begin_backend(w, i, AUTH, "auth.login", payload, AUTH_LOGIN))
      error_response(w, i, 503, "authentication_unavailable", NULL);
  } else {
    unsigned char raw[32];
    if (hex_decode(c->sid, 32, raw)) {
      error_response(w, i, 401, "invalid_session", NULL);
      return;
    }
    explicit_bzero(raw, sizeof(raw));
    if (c->endpoint == LOGOUT && c->body_length && json_keys(&j, 0, NULL, 0)) {
      error_response(w, i, 400, "invalid_request", NULL);
      return;
    }
    if (c->endpoint == PASSWORD) {
      const char *const keys[] = {"current_password", "new_password"};
      char old[MGMT_PASSWORD_MAX + 1], next[MGMT_PASSWORD_MAX + 1];
      bool valid = c->body_length && !json_keys(&j, 0, keys, 2) &&
                   json_string(&j, json_get(&j, 0, "current_password"), old,
                               sizeof(old)) > 0 &&
                   json_string(&j, json_get(&j, 0, "new_password"), next,
                               sizeof(next)) > 0;
      explicit_bzero(old, sizeof(old));
      explicit_bzero(next, sizeof(next));
      if (!valid) {
        error_response(w, i, 400, "invalid_request", NULL);
        return;
      }
      memcpy(c->wifi_data, c->input + c->body_offset, c->body_length);
      c->wifi_data[c->body_length] = 0;
    }
    if (c->endpoint == PREPARE) {
      const char *const keys[] = {"changes"};
      int changes;
      if (!*c->ifmatch || !*c->idem || !c->body_length ||
          json_keys(&j, 0, keys, 1) ||
          (changes = json_get(&j, 0, "changes")) < 0 ||
          j.t[changes].type != '{') {
        error_response(w, i, 400, "invalid_request", NULL);
        return;
      }
    }
    if (!auth_payload(c, payload, sizeof(payload), mutation)) {
      error_response(w, i, 400, "invalid_request", NULL);
      return;
    }
    const char *op = c->endpoint == LOGOUT    ? "auth.logout"
                     : c->endpoint == SESSION ? "auth.session"
                     : mutation               ? "session.authorize"
                                              : "session.validate";
    enum backend_stage stage = c->endpoint == LOGOUT    ? AUTH_LOGOUT
                               : c->endpoint == SESSION ? AUTH_SESSION
                                                        : AUTH_VALIDATION;
    if (!begin_backend(w, i, AUTH, op, payload, stage))
      error_response(w, i, 503, "authentication_unavailable", NULL);
  }
  explicit_bzero(payload, sizeof(payload));
  explicit_bzero(c->input, c->input_capacity);
}
static int response_result(const char *buf, size_t n, const char *id,
                           struct json *j, unsigned *status, char *code,
                           size_t cap) {
  uint64_t v, s;
  char received[49];
  if (json_parse(j, buf, n) || json_uint(j, json_get(j, 0, "version"), &v) ||
      v != 1 ||
      json_string(j, json_get(j, 0, "request_id"), received, sizeof(received)) <
          0 ||
      strcmp(received, id) || json_uint(j, json_get(j, 0, "status"), &s) ||
      s < 200 || s > 599)
    return -1;
  *status = (unsigned)s;
  int error = json_get(j, 0, "error");
  if (s >= 400) {
    if (json_string(j, json_get(j, error, "code"), code, cap) < 0)
      snprintf(code, cap, "backend_unavailable");
    return -1;
  }
  return json_get(j, 0, "result");
}
static void json_object_copy(const struct json *j, int token, char *out,
                             size_t cap) {
  if (token < 0 || j->t[token].type != '{' ||
      (size_t)(j->t[token].end - j->t[token].start) >= cap) {
    out[0] = 0;
    return;
  }
  size_t n = (size_t)(j->t[token].end - j->t[token].start);
  memcpy(out, j->s + j->t[token].start, n);
  out[n] = 0;
}
static void close_session_streams(struct web *w, const char *sid,
                                  unsigned except) {
  for (unsigned i = 0; i < MGMT_HTTP_CLIENTS; i++)
    if (i != except && w->clients[i].fd >= 0 &&
        (w->clients[i].stream || w->clients[i].reserved) &&
        secure_equal(w->clients[i].sid, sid, 64))
      http_close(w, i);
}
static bool sse_sample(struct http_client *c, const char *body, size_t n) {
  char frame[MGMT_IPC_MAX + 1024];
  if (n + 26 >= sizeof(frame))
    return false;
  int prefix = snprintf(frame, sizeof(frame), "event: snapshot\ndata: ");
  memcpy(frame + prefix, body, n);
  frame[prefix + n] = '\n';
  frame[prefix + n + 1] = '\n';
  return enqueue(c, frame, (size_t)prefix + n + 2);
}
static bool start_stream_check(struct web *w, unsigned i, const char *body,
                               size_t n) {
  struct http_client *c = &w->clients[i];
  if (c->check >= 0 || n >= sizeof(c->pending_sample) ||
      boottime_ms() >= c->expires)
    return false;
  c->check = ipc_connect(AUTH);
  if (c->check < 0)
    return false;
  char payload[256], request[512];
  if (!auth_payload(c, payload, sizeof(payload), false))
    return false;
  int size =
      ipc_request(request, sizeof(request), c->id, "session.validate", payload);
  if (size < 0 || send(c->check, request, (size_t)size,
                       MSG_DONTWAIT | MSG_NOSIGNAL) != size)
    return false;
  memcpy(c->pending_sample, body, n);
  c->pending_sample[n] = 0;
  c->pending_length = n;
  c->backend_deadline = boottime_ms() + 250;
  return web_watch(w, c->check, 300 + i, c->generation, EPOLLIN | EPOLLRDHUP,
                   true) == 0;
}
static void backend_response(struct web *w, unsigned i, bool check) {
  struct http_client *c = &w->clients[i];
  int fd = check ? c->check : c->backend;
  if (fd < 0)
    return;
  char buf[MGMT_IPC_MAX + 1];
  int n = ipc_recv(fd, buf, sizeof(buf));
  if (n == -2)
    return;
  if (n < 0) {
    if (c->stream)
      http_close(w, i);
    else
      error_response(w, i, 503, "backend_unavailable", NULL);
    return;
  }
  struct json j;
  unsigned status = 503;
  char code[80] = "backend_unavailable";
  /* Streaming notifications retain the original subscription request ID. */
  int result =
      response_result(buf, (size_t)n, c->id, &j, &status, code, sizeof(code));
  if (result < 0) {
    if (c->stream)
      http_close(w, i);
    else
      error_response(w, i, status, code,
                     status == 429 ? "Retry-After: 5\r\n" : NULL);
    explicit_bzero(buf, sizeof(buf));
    return;
  }
  if (check) {
    if(guard_blocked(c->source)||(c->remote&&!web_policy_read().tailnet)){http_close(w,i);return;}
    close_fd(&c->check);
    if (boottime_ms() >= c->expires ||
        !sse_sample(c, c->pending_sample, c->pending_length))
      http_close(w, i);
    else {
      c->pending_length = 0;
      web_watch(w, c->fd, 100 + i, c->generation,
                EPOLLIN | EPOLLOUT | EPOLLRDHUP, false);
    }
    explicit_bzero(buf, sizeof(buf));
    return;
  }
  if (c->stream) {
    char sample[8192];
    json_object_copy(&j, result, sample, sizeof(sample));
    if (!*sample || !start_stream_check(w, i, sample, strlen(sample)))
      http_close(w, i);
    return;
  }
  if (c->stage != SUBSCRIBE)
    close_fd(&c->backend);
  if (c->stage == ENSURING) {
    c->needs_retry = true;
    c->retry_at = boottime_ms() + 10;
    return;
  }
  if (c->stage == AUTH_LOGIN || c->stage == AUTH_SESSION) {
    char csrf[65], session[512], token[65] = "", body[1024], extra[256] = "";
    unsigned char raw[32];
    if (json_string(&j, json_get(&j, result, "csrf_token"), csrf,
                    sizeof(csrf)) != 64 ||
        hex_decode(csrf, 32, raw)) {
      error_response(w, i, 503, "authentication_unavailable", NULL);
      return;
    }
    json_object_copy(&j, json_get(&j, result, "session"), session,
                     sizeof(session));
    if (!*session) {
      error_response(w, i, 503, "authentication_unavailable", NULL);
      return;
    }
    if (c->stage == AUTH_LOGIN) {
      if (json_string(&j, json_get(&j, result, "token"), token,
                      sizeof(token)) != 64 ||
          hex_decode(token, 32, raw)) {
        error_response(w, i, 503, "authentication_unavailable", NULL);
        return;
      }
      uint64_t lifetime=0;
      if(json_uint(&j,json_get(&j,json_get(&j,result,"session"),"expires_in_seconds"),&lifetime)||
         !lifetime||lifetime>MGMT_SESSION_MAX_SECONDS){http_close(w,i);return;}
      snprintf(extra, sizeof(extra),
               "Set-Cookie: mgmt_sid=%s; HttpOnly; Secure; SameSite=Strict; "
               "Path=/api/v1; Max-Age=%u\r\n",
               token, (unsigned)lifetime);
      uint64_t queue = 0, execution = 0;
      if (!json_uint(&j, json_get(&j, result, "queue_wait_ms"), &queue) &&
          !json_uint(&j, json_get(&j, result, "kdf_execution_ms"),
                     &execution)) {
        size_t used = strlen(extra);
        snprintf(extra + used, sizeof(extra) - used,
                 "Server-Timing: kdf;dur=%llu, queue;dur=%llu\r\n",
                 (unsigned long long)execution, (unsigned long long)queue);
      }
    }
    int size = snprintf(
        body, sizeof(body),
        "{\"authenticated\":true,\"session\":%s,\"csrf_token\":\"%s\"}",
        session, csrf);
    if (size < 0 || (size_t)size >= sizeof(body))
      error_response(w, i, 500, "internal_error", NULL);
    else
      response(w, i, 200, "application/json; charset=utf-8", body, (size_t)size,
               extra);
    explicit_bzero(token, sizeof(token));
    explicit_bzero(buf, sizeof(buf));
    explicit_bzero(extra, sizeof(extra));
    return;
  }
  if (c->stage == AUTH_LOGOUT) {
    close_session_streams(w, c->sid, i);
    response(w, i, 204, "application/json; charset=utf-8", "", 0,
             "Set-Cookie: mgmt_sid=; HttpOnly; Secure; SameSite=Strict; "
             "Path=/api/v1; Max-Age=0\r\n"
             "Set-Cookie: sid=; HttpOnly; Secure; SameSite=Strict; "
             "Path=/api/v1; Max-Age=0\r\n"
             "Set-Cookie: sid=; HttpOnly; Secure; SameSite=Strict; "
             "Path=/; Max-Age=0\r\n");
    return;
  }
  if (c->stage == AUTH_VALIDATION) {
    uint64_t expires;
    if (json_uint(&j, json_get(&j, result, "expires_boottime_ms"), &expires) ||
        expires <= boottime_ms() ||
        expires - boottime_ms() > MGMT_SESSION_MAX_SECONDS * 1000u) {
      error_response(w, i, 401, "invalid_session", NULL);
      return;
    }
    c->expires = expires;
    if(c->endpoint>=WIFI_APPLY&&c->endpoint<=DIAGNOSTIC) {
      char payload[MGMT_IPC_MAX-512];struct buffer b;buffer_init(&b,payload,sizeof(payload));
      buffer_printf(&b,"{\"token\":");buffer_string(&b,c->sid);
      buffer_printf(&b,",\"csrf\":");buffer_string(&b,c->csrf);
      buffer_printf(&b,",\"data\":%s}",c->wifi_data);
      const char *op=c->endpoint==WIFI_APPLY?"wifi.apply":c->endpoint==WIFI_STATUS?"wifi.status":
        c->endpoint==WIFI_CONFIRM?"wifi.confirm":c->endpoint==WIFI_REVERT?"wifi.revert":
        c->endpoint==TS_STATUS?"tailscale.status":c->endpoint==TS_LOGIN?"tailscale.login":
        c->endpoint==TS_LOGOUT?"tailscale.logout":c->endpoint==TS_STOP?"tailscale.stop":
        c->endpoint==SETTINGS_READ?"settings.read":c->endpoint==SETTINGS_APPLY?"settings.apply":
        c->endpoint==SETTINGS_STATUS?"settings.status":c->endpoint==SETTINGS_CONFIRM?"settings.confirm":
        c->endpoint==SETTINGS_REVERT?"settings.revert":c->endpoint==TERMINAL_OPEN?"terminal.open":
        c->endpoint==TERMINAL_READ?"terminal.read":c->endpoint==TERMINAL_WRITE?"terminal.write":
        c->endpoint==TERMINAL_RESIZE?"terminal.resize":c->endpoint==TERMINAL_CLOSE?"terminal.close":"diagnostic.run";
      if(b.failed||!begin_backend(w,i,CONFIG,op,payload,CONFIG_READ))error_response(w,i,503,"wifi_backend_unavailable",NULL);
      explicit_bzero(payload,sizeof(payload));return;
    }
    if (c->endpoint == PASSWORD) {
      if (!persistent_configuration()) {
        error_response(w, i, 503, "persistent_storage_unavailable", NULL);
        return;
      }
      char payload[4096];
      struct buffer buffer;
      buffer_init(&buffer, payload, sizeof(payload));
      buffer_printf(&buffer, "{\"token\":"); buffer_string(&buffer, c->sid);
      buffer_printf(&buffer, ",\"csrf\":"); buffer_string(&buffer, c->csrf);
      buffer_printf(&buffer, ",\"source\":"); buffer_string(&buffer, c->source);
      size_t length = strlen(c->wifi_data);
      if (length < 2 || c->wifi_data[0] != '{') {
        error_response(w, i, 400, "invalid_request", NULL);
        return;
      }
      buffer_printf(&buffer, ",%s", c->wifi_data + 1);
      if (buffer.failed || !begin_backend(w, i, AUTH, "auth.password", payload, CONFIG_READ))
        error_response(w, i, 503, "authentication_unavailable", NULL);
      explicit_bzero(payload, sizeof(payload));
      explicit_bzero(c->wifi_data, sizeof(c->wifi_data));
      return;
    }
    if (c->endpoint >= CONFIG_GET && c->endpoint <= ROLLBACK) {
      char payload[320];
      struct buffer b;
      buffer_init(&b, payload, sizeof(payload));
      buffer_printf(&b, "{\"token\":");
      buffer_string(&b, c->sid);
      buffer_printf(&b, ",\"csrf\":");
      buffer_string(&b, c->csrf);
      buffer_printf(&b, ",\"mutation\":%u}",
                    c->endpoint != CONFIG_GET && c->endpoint != TX_STATUS);
      const char *op = c->endpoint == CONFIG_GET ? "config.get"
                       : c->endpoint == PREPARE  ? "config.prepare"
                       : c->endpoint == APPLY    ? "config.apply"
                       : c->endpoint == CONFIRM  ? "config.confirm"
                       : c->endpoint == ROLLBACK ? "config.rollback"
                                                 : "config.status";
      if (b.failed || !begin_backend(w, i, CONFIG, op, payload, CONFIG_READ))
        error_response(w, i, 503, "backend_unavailable", NULL);
      return;
    }
    if (c->endpoint == STREAM) {
      unsigned streams = 0;
      for (unsigned k = 0; k < MGMT_HTTP_CLIENTS; k++)
        streams += w->clients[k].fd >= 0 && w->clients[k].reserved;
      if (streams >= MGMT_SSE_CLIENTS) {
        error_response(w, i, 503, "telemetry_busy", NULL);
        return;
      }
      c->reserved = true;
    }
    const char *op = c->endpoint == SUMMARY        ? "system.summary"
                     : c->endpoint == UI_STATE     ? "ui.state"
                     : c->endpoint == CAPABILITIES ? "system.capabilities"
                     : c->endpoint == INTERFACES   ? "network.interfaces"
                     : c->endpoint == STREAM       ? "telemetry.subscribe"
                                                   : "telemetry.snapshot";
    if (!begin_backend(w, i, STATS, op, "{}",
                       c->endpoint == STREAM ? SUBSCRIBE : STATS_READ))
      error_response(w, i, 503, "backend_unavailable", NULL);
    return;
  }
  char body[MGMT_IPC_MAX-512];
  json_object_copy(&j, result, body, sizeof(body));
  if (!*body) {
    error_response(w, i, 503, "backend_unavailable", NULL);
    return;
  }
  if (c->stage == SUBSCRIBE) {
    if (boottime_ms() >= c->expires) {
      http_close(w, i);
      return;
    }
    const char *headers =
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: "
        "no-store\r\nConnection: close\r\nX-Content-Type-Options: "
        "nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: "
        "default-src 'self'; object-src 'none'; base-uri 'none'; "
        "frame-ancestors 'none'\r\n\r\n";
    if (!enqueue(c, headers, strlen(headers)) ||
        !sse_sample(c, body, strlen(body))) {
      http_close(w, i);
      return;
    }
    c->stream = true;
    c->deadline = c->expires;
    web_watch(w, c->fd, 100 + i, c->generation, EPOLLIN | EPOLLOUT | EPOLLRDHUP,
              false);
    return;
  }
  char extra[128] = "";
  if (c->stage == CONFIG_READ) {
    char revision[67];
    if (json_string(&j, json_get(&j, result, "revision"), revision,
                    sizeof(revision)) > 0) {
      bool safe = true;
      for (char *p = revision; *p; p++)
        if (!isalnum((unsigned char)*p) && *p != '-')
          safe = false;
      if (safe)
        snprintf(extra, sizeof(extra), "ETag: \"%s\"\r\n", revision);
    }
  }
  response(w, i, status, "application/json; charset=utf-8", body, strlen(body),
           extra);
}
static bool tls_error(struct http_client *c, int value) {
  int error = SSL_get_error(c->ssl, value);
  return error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE;
}
static void transport(struct web *w, unsigned i, uint32_t flags) {
  struct http_client *c = &w->clients[i];
  if (c->stream && boottime_ms() >= c->expires) {
    http_close(w, i);
    return;
  }
  if (flags & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) {
    http_close(w, i);
    return;
  }
  if (!c->handshake) {
    int ret = SSL_accept(c->ssl);
    if (ret != 1) {
      if (tls_error(c, ret))
        http_close(w, i);
      else
        web_watch(w, c->fd, 100 + i, c->generation,
                  EPOLLIN | (SSL_want_write(c->ssl) ? EPOLLOUT : 0) |
                      EPOLLRDHUP,
                  false);
      return;
    }
    c->handshake = true;
    c->deadline = boottime_ms() + 5000;
  }
  if (c->count) {
    struct frame *f = &c->output[c->head];
    size_t written = 0;
    int ret = SSL_write_ex(c->ssl, f->data + f->offset, f->length - f->offset,
                           &written);
    if (ret == 1) {
      f->offset += written;
      if (f->offset == f->length) {
        explicit_bzero(f, sizeof(*f));
        c->head = (c->head + 1) % MGMT_SSE_QUEUE;
        c->count--;
      }
    } else {
      int error = SSL_get_error(c->ssl, ret);
      if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
        http_close(w, i);
        return;
      }
      web_watch(w, c->fd, 100 + i, c->generation,
                EPOLLIN | (error == SSL_ERROR_WANT_WRITE ? EPOLLOUT : 0) |
                    EPOLLRDHUP,
                false);
      return;
    }
  }
  if (!c->count && c->asset >= 0) {
    if(!c->output){http_close(w,i);return;}
    struct frame *f = &c->output[c->head];
    size_t want = c->asset_remaining < sizeof(f->data) ? c->asset_remaining : sizeof(f->data);
    ssize_t n;
    do { n = read(c->asset,f->data,want); } while (n < 0 && errno == EINTR);
    if (n <= 0 || (size_t)n > c->asset_remaining) { http_close(w,i); return; }
    f->length = (size_t)n; f->offset = 0; c->count = 1;
    c->asset_remaining -= (size_t)n;
    if (!c->asset_remaining) close_fd(&c->asset);
  }
  if (!c->count && c->closing) {
    safe_log_request("webd", c->id, "http_complete", c->response_status,
                     boottime_ms() - c->started);
    http_close(w, i);
    return;
  }
  if ((flags & EPOLLIN) || SSL_want_write(c->ssl)) {
    if (c->handled) {
      char extra[32];
      size_t got = 0;
      int ret = SSL_read_ex(c->ssl, extra, sizeof(extra), &got);
      if (ret == 1 || tls_error(c, ret)) {
        http_close(w, i);
        return;
      }
    } else
      for (unsigned budget = 0; budget < 8; budget++) {
        size_t got = 0, space = c->input_capacity - c->received - 1;
        if (!space) {
          error_response(w, i, 413, "body_too_large", NULL);
          break;
        }
        int ret = SSL_read_ex(c->ssl, c->input + c->received, space, &got);
        if (ret != 1) {
          if (tls_error(c, ret))
            http_close(w, i);
          break;
        }
        if(!c->admitted){
          c->admitted=true;
          if(!budget_charge(c->source,c->remote,REQUEST,0)){http_close(w,i);return;}
          if(c->remote&&!web_policy_read().tailnet){
            response(w,i,403,"text/html; charset=utf-8",denied_page,sizeof(denied_page)-1,NULL);
            return;
          }
        }
        if (memchr(c->input + c->received, 0, got)) {
          error_response(w, i, 400, "invalid_request", NULL);
          break;
        }
        c->received += got;
        c->input[c->received] = 0;
        if (!c->headers) {
          char *end = strstr(c->input, "\r\n\r\n");
          if (!end) {
            if (c->received > MGMT_HEADER_MAX)
              error_response(w, i, 413, "headers_too_large", NULL);
            continue;
          }
          size_t header = (size_t)(end - c->input) + 4;
          if (header > MGMT_HEADER_MAX) {
            error_response(w, i, 413, "headers_too_large", NULL);
            break;
          }
          int parsed = parse_headers(c, header);
          if (parsed) {
            error_response(w, i,
                           parsed == -2 ? 413 : 400,
                           c->parse_error ? c->parse_error : "invalid_http_headers", NULL);
            break;
          }
          size_t needed = c->body_offset+c->body_length+1;
          if (needed > c->input_capacity) {
            if (needed > MGMT_HEADER_MAX+MGMT_BODY_MAX+1) {
              error_response(w,i,413,"body_too_large",NULL); break;
            }
            char *next = realloc(c->input,needed);
            if (!next) { http_close(w,i); return; }
            c->input=next; c->input_capacity=needed;
          }
        }
        if (c->received > c->body_offset + c->body_length) {
          error_response(w, i, 400, "pipelining_not_supported", NULL);
          break;
        }
        if (c->received == c->body_offset + c->body_length) {
          handle_http(w, i);
          break;
        }
      }
  }
  if (c->fd >= 0)
    web_watch(w, c->fd, 100 + i, c->generation,
              EPOLLIN | (c->count || SSL_want_write(c->ssl) ? EPOLLOUT : 0) |
                  EPOLLRDHUP,
              false);
}
int webd_main(int listener, const char *origin) {
  signal(SIGPIPE, SIG_IGN);
  static struct web w;
  memset(&w, 0, sizeof(w));
  w.listener = listener;
  w.running = true;
  if (!origin || strncmp(origin, "https://", 8) ||
      strlen(origin) >= sizeof(w.origin) || drop_identity(WEB))
    return 1;
  snprintf(w.origin, sizeof(w.origin), "%s", origin);
  snprintf(w.host, sizeof(w.host), "%s", origin + 8);
  bool tunnel[2]={false,false};
  for(int j=0;j<2;j++){
    int listening=0;socklen_t n=sizeof(listening);
    tunnel[j]=!mgmt_test && !getsockopt(6+j,SOL_SOCKET,SO_ACCEPTCONN,&listening,&n) && listening;
  }
  w.tls = SSL_CTX_new(TLS_server_method());
  if (!w.tls || !SSL_CTX_set_min_proto_version(w.tls, TLS1_2_VERSION))
    return 1;
  SSL_CTX_set_options(w.tls, SSL_OP_NO_COMPRESSION | SSL_OP_NO_TICKET);
  SSL_CTX_set_session_cache_mode(w.tls, SSL_SESS_CACHE_OFF);
  BIO *certbio = BIO_new_fd(4, BIO_NOCLOSE),
      *keybio = BIO_new_fd(5, BIO_NOCLOSE);
  X509 *cert = certbio ? PEM_read_bio_X509(certbio, NULL, NULL, NULL) : NULL;
  EVP_PKEY *key =
      keybio ? PEM_read_bio_PrivateKey(keybio, NULL, NULL, NULL) : NULL;
  int okay = cert && key && SSL_CTX_use_certificate(w.tls, cert) &&
             SSL_CTX_use_PrivateKey(w.tls, key) &&
             SSL_CTX_check_private_key(w.tls);
  BIO_free(certbio);
  BIO_free(keybio);
  X509_free(cert);
  EVP_PKEY_free(key);
  close(4);
  close(5);
  if (!okay)
    return 1;
  SSL_CTX_set_mode(w.tls, SSL_MODE_ENABLE_PARTIAL_WRITE |
                              SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  w.ep = epoll_create1(EPOLL_CLOEXEC);
  w.signal = signal_fd();
  w.timer = timer_fd(0);
  if (w.ep < 0 || w.signal < 0 || w.timer < 0)
    return 1;
  web_watch(&w, listener, 1, 0, EPOLLIN, true);
  for(int j=0;j<2;j++)if(tunnel[j])web_watch(&w,6+j,4+j,0,EPOLLIN,true);
  web_watch(&w, w.signal, 2, 0, EPOLLIN, true);
  web_watch(&w, w.timer, 3, 0, EPOLLIN, true);
  for (unsigned i = 0; i < MGMT_HTTP_CLIENTS; i++)
    w.clients[i].fd = w.clients[i].backend = w.clients[i].check = w.clients[i].asset = -1;
  activity(0, 0, 0);
  while (w.running) {
    uint64_t now = boottime_ms(), next = UINT64_MAX;
    for (unsigned i = 0; i < MGMT_HTTP_CLIENTS; i++) {
      struct http_client *c = &w.clients[i];
      if (c->fd < 0)
        continue;
      if (local_ban(c->source,c->remote,now) || now >= c->deadline || (c->stream && now >= c->expires) ||
          (c->check >= 0 && now >= c->backend_deadline)) {
        http_close(&w, i);
        continue;
      }
      if (c->needs_retry && now >= c->retry_at && !retry_backend(&w, i)) {
        error_response(&w, i, 503, "backend_unavailable", NULL);
        continue;
      }
      if (c->needs_retry && c->retry_at < next)
        next = c->retry_at;
      if (c->deadline < next)
        next = c->deadline;
      if (c->check >= 0 && c->backend_deadline < next)
        next = c->backend_deadline;
    }
    timer_arm(w.timer, next);
    struct epoll_event events[32];
    int count = epoll_wait(w.ep, events, 32, -1);
    if (count < 0 && errno == EINTR)
      continue;
    if (count < 0)
      break;
    for (int e = 0; e < count; e++) {
      unsigned tag = (unsigned)(events[e].data.u64 >> 32);
      uint32_t generation = (uint32_t)events[e].data.u64;
      if (tag == 1 || tag==4 || tag==5) {
        for (unsigned k = 0; k < 8; k++) {
          struct sockaddr_storage peer;
          socklen_t len = sizeof(peer);
          int fd = accept4(tag==1?listener:(int)tag+2, (void *)&peer, &len,
                           SOCK_CLOEXEC | SOCK_NONBLOCK);
          if (fd < 0)
            break;
          char source[INET6_ADDRSTRLEN];
          bool remote=tag!=1;
          int af=peer.ss_family;
          if((af!=AF_INET && af!=AF_INET6) ||
             !inet_ntop(af,af==AF_INET?(void*)&((struct sockaddr_in*)&peer)->sin_addr:(void*)&((struct sockaddr_in6*)&peer)->sin6_addr,source,sizeof(source)) ||
             !budget_charge(source,remote,CONNECTION,0)||!capacity_available(&w,source,remote)||guard_blocked(source)){
            close(fd);continue;
          }
          unsigned i;
          for (i = 0; i < MGMT_HTTP_CLIENTS && w.clients[i].fd >= 0; i++)
            ;
          if (i == MGMT_HTTP_CLIENTS) {
            close_fd(&fd);
            continue;
          }
          struct http_client *c = &w.clients[i];
          memset(c, 0, sizeof(*c));
          c->fd = fd;
          c->backend = c->check = c->asset = -1;
          c->input_capacity = MGMT_HEADER_MAX+1;
          c->input = calloc(1,c->input_capacity);
          if (!c->input) { http_close(&w,i); continue; }
          c->generation = ++w.generation;
          c->deadline = boottime_ms() + 5000;
          c->started = boottime_ms();
          strcpy(c->source,source);c->remote=remote;
          if(remote){
            struct sockaddr_storage local;
            socklen_t sz=sizeof(local);
            char ip[INET6_ADDRSTRLEN];
            if(getsockname(fd,(void*)&local,&sz)||
               !inet_ntop(af,af==AF_INET?(void*)&((struct sockaddr_in*)&local)->sin_addr:(void*)&((struct sockaddr_in6*)&local)->sin6_addr,ip,sizeof(ip))){
              http_close(&w,i);continue;
            }
            snprintf(c->authority,sizeof(c->authority),af==AF_INET?"%s":"[%s]",ip);
          }
          unsigned char random[8];
          if (random_bytes(random, sizeof(random))) {
            http_close(&w, i);
            continue;
          }
          hex_encode(random, sizeof(random), c->id);
          int size = 16384;
          setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
          c->ssl = SSL_new(w.tls);
          if (!c->ssl || !SSL_set_fd(c->ssl, fd)) {
            http_close(&w, i);
            continue;
          }
          SSL_set_accept_state(c->ssl);
          web_watch(&w, fd, 100 + i, c->generation, EPOLLIN | EPOLLRDHUP, true);
        }
        activity(active_clients(&w), 0, 0);
      } else if (tag == 2) {
        struct signalfd_siginfo s;
        while (read(w.signal, &s, sizeof(s)) == sizeof(s))
          if (s.ssi_signo == SIGUSR1) {
            /* Revoke every authenticated connection immediately. The one
             * password-change RPC may finish delivering its durable result.
             */
            for (unsigned k = 0; k < MGMT_HTTP_CLIENTS; k++) {
              struct http_client *client = &w.clients[k];
              bool password_result = client->endpoint == PASSWORD &&
                                     client->stage == CONFIG_READ;
              if (client->fd >= 0 && *client->sid && !password_result)
                http_close(&w, k);
            }
          } else if (s.ssi_signo != SIGCHLD) {
            if (active_clients(&w))
              activity(active_clients(&w), 0, 0);
            else
              w.running = false;
          }
      } else if (tag == 3) {
        uint64_t v;
        (void)read(w.timer, &v, sizeof(v));
      } else {
        unsigned i = tag >= 300   ? tag - 300
                     : tag >= 200 ? tag - 200
                                  : tag - 100;
        if (i >= MGMT_HTTP_CLIENTS || w.clients[i].fd < 0 ||
            w.clients[i].generation != generation)
          continue;
        if (tag >= 300)
          backend_response(&w, i, true);
        else if (tag >= 200)
          backend_response(&w, i, false);
        else
          transport(&w, i, events[e].events);
      }
    }
  }
  for (unsigned i = 0; i < MGMT_HTTP_CLIENTS; i++)
    http_close(&w, i);
  SSL_CTX_free(w.tls);
  return 0;
}
