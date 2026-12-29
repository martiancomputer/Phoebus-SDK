/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "common.h"
#include "settings.h"
#include "platform.h"
#include "network.h"
#include "wireless.h"
#include "policy.h"
#include "vpn.h"
#include "administration.h"
#include "terminal.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <math.h>
#include <net/if.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/x509v3.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct service_state {
  pid_t pid;
  unsigned busy, sessions;
  uint64_t idle, sequence;
  bool stopping;
};
static int tls_prepare_local(const char *address) {
  char fixed[128], path[768], old[64];
  path_name(path, sizeof(path), RUNTIME "/tls");
  if (mkdir(path, 0700) && errno != EEXIST)
    return -1;
  int dir = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat st;
  if (dir < 0 || fstat(dir, &st) || st.st_uid != (mgmt_test ? geteuid() : 0) ||
      (st.st_mode & 0077)) {
    close_fd(&dir);
    return -1;
  }
  if (read_small(RUNTIME "/tls/address", old, sizeof(old)) > 0 &&
      !strcmp(old, address)) {
    close_fd(&dir);
    return 0;
  }
  EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
  X509 *cert = X509_new();
  BIO *keybio = BIO_new(BIO_s_mem()), *certbio = BIO_new(BIO_s_mem());
  int ret = -1;
  if (!key || !cert || !keybio || !certbio)
    goto out;
  unsigned char random[8];
  if (random_bytes(random, sizeof(random)))
    goto out;
  uint64_t serial = 0;
  memcpy(&serial, random, sizeof(serial));
  serial &= INT64_MAX;
  if (!X509_set_version(cert, 2) ||
      !ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert), serial) ||
      !ASN1_TIME_set_string(X509_getm_notBefore(cert), "20200101000000Z") ||
      !ASN1_TIME_set_string(X509_getm_notAfter(cert), "20400101000000Z") ||
      !X509_set_pubkey(cert, key))
    goto out;
  X509_NAME *name = X509_NAME_new();
  if (!name)
    goto out;
  int subject_ok =
      X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                (const unsigned char *)"router-management",
                                -1, -1, 0) &&
      X509_set_subject_name(cert, name) && X509_set_issuer_name(cert, name);
  X509_NAME_free(name);
  if (!subject_ok)
    goto out;
  snprintf(fixed, sizeof(fixed), "IP:%s", address);
  X509_EXTENSION *extension =
      X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name, fixed);
  if (!extension)
    goto out;
  int added = X509_add_ext(cert, extension, -1);
  X509_EXTENSION_free(extension);
  if (!added || !X509_sign(cert, key, EVP_sha256()))
    goto out;
  if (!PEM_write_bio_PrivateKey(keybio, key, NULL, NULL, 0, NULL, NULL) ||
      !PEM_write_bio_X509(certbio, cert))
    goto out;
  BUF_MEM *k, *c;
  BIO_get_mem_ptr(keybio, &k);
  BIO_get_mem_ptr(certbio, &c);
  if (atomic_write(dir, "key.pem", k->data, k->length, 0600) ||
      atomic_write(dir, "cert.pem", c->data, c->length, 0600) ||
      atomic_write(dir, "address", address, strlen(address), 0600))
    goto out;
  unsigned char digest[32];
  unsigned len = 0;
  char hex[65];
  if (!X509_digest(cert, EVP_sha256(), digest, &len) || len != 32)
    goto out;
  hex_encode(digest, 32, hex);
  if (atomic_write(dir, "fingerprint", hex, 64, 0600))
    goto out;
  fprintf(stderr, "mgmtd: RAM trial HTTPS certificate SHA256=%s\n", hex);
  ret = 0;
out:
  if (keybio) {
    BUF_MEM *k;
    BIO_get_mem_ptr(keybio, &k);
    if (k && k->data)
      explicit_bzero(k->data, k->length);
  }
  BIO_free(keybio);
  BIO_free(certbio);
  X509_free(cert);
  EVP_PKEY_free(key);
  close_fd(&dir);
  return ret;
}
static int tls_prepare(const char *address) {
  pid_t child=fork();if(child<0)return -1;
  if(!child)_exit(tls_prepare_local(address)?1:0);
  int status;pid_t waited;
  do {waited=waitpid(child,&status,0);}while(waited<0&&errno==EINTR);
  return waited==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0?0:-1;
}

static int lan_address(char *out, size_t cap, unsigned *prefix) {
  if (mgmt_test) {
    snprintf(out, cap, "127.0.0.1");
    if (prefix)
      *prefix = 8;
    return 0;
  }
  struct ifaddrs *list;
  if (getifaddrs(&list))
    return -1;
  int ret = -1;
  for (struct ifaddrs *i = list; i; i = i->ifa_next)
    if (i->ifa_addr && i->ifa_netmask && !strcmp(i->ifa_name, "br0") &&
        i->ifa_addr->sa_family == AF_INET) {
      struct sockaddr_in *s = (void *)i->ifa_addr,
                         *mask = (void *)i->ifa_netmask;
      if (!inet_ntop(AF_INET, &s->sin_addr, out, (socklen_t)cap))
        continue;
      if (prefix) {
        uint32_t m = ntohl(mask->sin_addr.s_addr);
        unsigned n = 0;
        while (m & 0x80000000u) {
          n++;
          m <<= 1;
        }
        if (m)
          continue;
        *prefix = n;
      }
      ret = 0;
      break;
    }
  freeifaddrs(list);
  return ret;
}
static unsigned listen_port(void) {
#ifdef MGMT_TEST
  if (mgmt_test) {
    const char *p = getenv("MGMT_TEST_PORT");
    if (p) {
      char *e;
      unsigned long n = strtoul(p, &e, 10);
      if (!*e && n >= 1024 && n < 65536)
        return (unsigned)n;
    }
  }
#endif
  return MGMT_HTTPS_PORT;
}
static int management_listener(const char *ip) {
  struct sockaddr_in a = {.sin_family = AF_INET,
                          .sin_port = htons((uint16_t)listen_port())};
  if (inet_pton(AF_INET, ip, &a.sin_addr) != 1)
    return -1;
  int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return -1;
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if ((!mgmt_test && setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "br0", 4)) ||
      bind(fd, (void *)&a, sizeof(a)) || listen(fd, 16)) {
    close_fd(&fd);
    return -1;
  }
  return fd;
}
/* A tunnel socket is bound to both its address and the kernel TUN.
 * The LAN listener retains independent activation and backlog capacity. */
static int tunnel_fd[2]={-1,-1};
static char tunnel_addr[2][INET6_ADDRSTRLEN];
static bool tunnel_scan(void) {
  if(mgmt_test)return false;
  struct ifaddrs *list;
  if(getifaddrs(&list))return false;
  char found[2][INET6_ADDRSTRLEN]={{0}};
  for(struct ifaddrs *it=list;it;it=it->ifa_next){
    if(!it->ifa_addr||strcmp(it->ifa_name,"tailscale0"))continue;
    if(it->ifa_addr->sa_family==AF_INET){
      struct in_addr *v=&((struct sockaddr_in*)it->ifa_addr)->sin_addr;
      if((ntohl(v->s_addr)>>22)==0x191)inet_ntop(AF_INET,v,found[0],sizeof(found[0]));
    }else if(it->ifa_addr->sa_family==AF_INET6){
      struct in6_addr *v=&((struct sockaddr_in6*)it->ifa_addr)->sin6_addr;
      if(!memcmp(v->s6_addr,"\xfd\x7a\x11\x5c\xa1\xe0",6))inet_ntop(AF_INET6,v,found[1],sizeof(found[1]));
    }
  }
  freeifaddrs(list);
  bool changed=false;
  for(unsigned j=0;j<2;j++){
    if(!strcmp(found[j],tunnel_addr[j]))continue;
    changed=true;close_fd(&tunnel_fd[j]);tunnel_addr[j][0]=0;
    if(!found[j][0])continue;
    int af=j?AF_INET6:AF_INET,fd=socket(af,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0),one=1;
    if(fd<0)continue;
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(listen_port())};
    struct sockaddr_in6 b={.sin6_family=AF_INET6,.sin6_port=htons(listen_port())};
    setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    if(setsockopt(fd,SOL_SOCKET,SO_BINDTODEVICE,"tailscale0",11) ||
       inet_pton(af,found[j],j?(void*)&b.sin6_addr:(void*)&a.sin_addr)!=1 ||
       bind(fd,j?(void*)&b:(void*)&a,j?sizeof(b):sizeof(a)) || listen(fd,6)){
      close(fd);continue;
    }
    tunnel_fd[j]=fd;strcpy(tunnel_addr[j],found[j]);
  }
  return changed;
}
static void roles_write(struct service_state *s, pid_t worker) {
  int dir = fixed_open(RUNTIME, O_RDONLY | O_DIRECTORY, 0);
  if (dir < 0)
    return;
  char text[512];
  struct buffer b;
  buffer_init(&b, text, sizeof(text));
  buffer_printf(&b, "0 %ld\n", (long)getpid());
  for (unsigned r = 1; r < ROLES; r++)
    if (s[r].pid > 0)
      buffer_printf(&b, "%u %ld\n", r, (long)s[r].pid);
  if (!b.failed)
    (void)atomic_write(dir, "roles", text, b.used, 0644);
  char pids[512];
  buffer_init(&b, pids, sizeof(pids));
  buffer_printf(&b, "mgmtd %ld\n", (long)getpid());
  for (unsigned r = 1; r < ROLES; r++)
    if (s[r].pid > 0)
      buffer_printf(&b, "%s %ld\n", role_names[r], (long)s[r].pid);
  if (worker > 0)
    buffer_printf(&b, "kdf-worker %ld\n", (long)worker);
  if (!b.failed)
    (void)atomic_write(dir, "pids", pids, b.used, 0644);
  close_fd(&dir);
}
static pid_t spawn(enum role r, int listener, const char *origin) {
  pid_t parent = getpid(), pid = fork();
  if (pid)
    return pid;
  if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
    _exit(127);
  int cert = -1, key = -1;
  if (r == WEB) {
    cert = fixed_open(RUNTIME "/tls/cert.pem", O_RDONLY, 0);
    key = fixed_open(RUNTIME "/tls/key.pem", O_RDONLY, 0);
    if (cert < 0 || key < 0)
      _exit(127);
    /* Move to high temporary fds first to avoid collisions with inherited
     * listener/cert/key numbers while setting the fixed activation ABI. */
    int l = fcntl(listener, F_DUPFD_CLOEXEC, 100),
        c = fcntl(cert, F_DUPFD_CLOEXEC, 100),
        k = fcntl(key, F_DUPFD_CLOEXEC, 100);
    int ts[2];
    for(int j=0;j<2;j++)ts[j]=tunnel_fd[j]<0?-1:fcntl(tunnel_fd[j],F_DUPFD_CLOEXEC,100);
    if (l < 0 || c < 0 || k < 0 || dup2(l, 3) < 0 || dup2(c, 4) < 0 ||
        dup2(k, 5) < 0)
      _exit(127);
    for(int j=0;j<2;j++){
      if(ts[j]<0)close(6+j);
      else if(dup2(ts[j],6+j)<0)_exit(127);
    }
  }
  for (int fd = r == WEB ? 8 : 3; fd < 128; fd++)
    close(fd);
  sigset_t empty;
  sigemptyset(&empty);
  sigprocmask(SIG_SETMASK, &empty, NULL);
  char envroot[320], envexec[600], envworker[600], envport[64];
  char *env[] = {
      "PATH=/usr/sbin:/usr/bin:/sbin:/bin", NULL, NULL, NULL, NULL, NULL};
#ifdef MGMT_TEST
  if (mgmt_test) {
    snprintf(envroot, sizeof(envroot), "MGMT_TEST_ROOT=%s", mgmt_prefix);
    snprintf(envexec, sizeof(envexec), "MGMT_TEST_EXECUTABLE=%s",
             mgmt_executable);
    snprintf(envworker, sizeof(envworker), "MGMT_TEST_WORKER=%s",
             worker_executable);
    snprintf(envport, sizeof(envport), "MGMT_TEST_PORT=%u", listen_port());
    env[1] = envroot;
    env[2] = envexec;
    env[3] = envworker;
    env[4] = envport;
  }
#else
  (void)envroot;
  (void)envexec;
  (void)envworker;
  (void)envport;
#endif
  char *argv[] = {(char *)role_names[r], r == WEB ? (char *)origin : NULL,
                  NULL};
  execve(mgmt_executable, argv, env);
  _exit(127);
}
int ensure_service(enum role r) {
  char payload[64], reply[512];
  snprintf(payload, sizeof(payload), "{\"service\":\"%s\"}", role_names[r]);
  int n =
      ipc_rpc(SUPERVISOR, "service.ensure", payload, reply, sizeof(reply), 200);
  if (n < 0)
    return -1;
  struct json j;
  uint64_t status;
  return json_parse(&j, reply, (size_t)n) ||
                 json_uint(&j, json_get(&j, 0, "status"), &status) ||
                 status != 200
             ? -1
             : 0;
}
int mgmtd_main(void) {
  if (prepare_runtime() || drop_identity(SUPERVISOR))
    return 1;
  int lock = fixed_open(RUNTIME "/supervisor.lock", O_RDWR | O_CREAT, 0600);
  if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB))
    return 1;
  (void)prctl(PR_SET_CHILD_SUBREAPER, 1);
  int ep = epoll_create1(EPOLL_CLOEXEC), local = ipc_listen(SUPERVISOR),
      signals = signal_fd(), timer = timer_fd(0), net = -1, listener = -1, boot_watch = -1;
  if (ep < 0 || local < 0 || signals < 0 || timer < 0)
    return 1;
  struct service_state services[ROLES] = {0};
  struct ipc_client clients[MGMT_IPC_CLIENTS];
  for (unsigned i = 0; i < MGMT_IPC_CLIENTS; i++)
    clients[i].fd = -1;
  int terminal_watch = -1, lease_watch = -1;
  pid_t lease_worker = 0;
  bool lease_pending = !mgmt_test;
  unsigned lease_attempts = 0;
  uint64_t lease_deadline = 0, lease_retry = 0;
  pid_t worker = 0;
  roles_write(services, 0);
  terminal_init();
  (void)wifi_init();
  if (settings_register_adapters(network_adapters, network_adapters_count) ||
      settings_register_adapters(wireless_adapters, wireless_adapter_count) ||
      settings_register_adapters(policy_adapters, policy_adapter_count) ||
      settings_register_adapters(vpn_adapters, vpn_adapters_count) ||
      settings_register_adapters(administration_adapters, administration_adapters_count) ||
      settings_register_adapters(tailscale_adapters, tailscale_adapters_count) ||
      settings_init())
    safe_log("mgmtd", "settings_recovery_required", 0, 0);
  epoll_add(ep, local, 1, EPOLLIN);
  epoll_add(ep, signals, 2, EPOLLIN);
  epoll_add(ep, timer, 3, EPOLLIN);
  if (!mgmt_test) {
    net = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                 NETLINK_ROUTE);
    struct sockaddr_nl nl = {.nl_family = AF_NETLINK,
                             .nl_groups = RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_LINK};
    if (net < 0 || bind(net, (void *)&nl, sizeof(nl)))
      return 1;
    epoll_add(ep, net, 4, EPOLLIN);
    boot_watch = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    char runtime_path[768];
    path_name(runtime_path, sizeof(runtime_path), RUNTIME);
    if (boot_watch < 0 || inotify_add_watch(boot_watch, runtime_path,
        IN_CREATE | IN_MOVED_TO | IN_CLOSE_WRITE) < 0 ||
        epoll_add(ep, boot_watch, 7, EPOLLIN)) return 1;
    lease_watch = inotify_add_watch(boot_watch, "/var/lib/misc",
                                   IN_CLOSE_WRITE | IN_MOVED_TO);
    if (lease_watch < 0) return 1;
    tailscale_network_event();
  }
  bool running = true, watching = false, scan_network = true;
  if (mgmt_notify_fd >= 0) {
    if (full_write(mgmt_notify_fd, "\n", 1))
      return 1;
    close_fd(&mgmt_notify_fd);
  }
  char address[INET_ADDRSTRLEN] = "", origin[96] = "";
  while (running) {
    char current[INET_ADDRSTRLEN];
    if (scan_network) {
      scan_network = false;
      int found = lan_address(current, sizeof(current), NULL);
      if (found)
        current[0] = 0;
      if (tunnel_scan() || strcmp(current, address)) {
        if (services[WEB].pid > 0) {
          kill(services[WEB].pid, SIGKILL);
          services[WEB].stopping = true;
        }
        close_fd(&listener);
        watching = false;
        address[0] = 0;
        if (*current && !tls_prepare(current)) {
          listener = management_listener(current);
          if (listener >= 0) {
            snprintf(address, sizeof(address), "%s", current);
            if (listen_port() == 443)
              snprintf(origin, sizeof(origin), "https://%s", address);
            else
              snprintf(origin, sizeof(origin), "https://%s:%u", address, listen_port());
          }
        }
      }
    }
    if (listener >= 0 && !services[WEB].pid && !watching) {
      if (epoll_add(ep, listener, 5, EPOLLIN))
        return 1;
      for(int j=0;j<2;j++)if(tunnel_fd[j]>=0)
        epoll_add(ep,tunnel_fd[j],5,EPOLLIN);
      watching = true;
    }
    uint64_t next = wifi_tick(), now = boottime_ms();
    uint64_t platform_deadline=platform_tick();
    if (platform_deadline<next) next=platform_deadline;
    if (lease_worker) {
      if (now >= lease_deadline) { kill(lease_worker, SIGKILL); lease_deadline = now + 1000; }
      if (lease_deadline < next) next = lease_deadline;
    } else if (lease_pending) {
      if (!settings_busy() && !wifi_busy() && !settings_recovery_required() && now >= lease_retry) {
        pid_t parent = getpid(), child = fork();
        if (!child) {
          if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent) _exit(125);
          for (int fd = 3; fd < 128; fd++) close(fd);
          _exit(policy_refresh_leases() ? 1 : 0);
        }
        if (child > 0) {
          lease_worker = child; lease_pending = false;
          lease_deadline = now + MGMT_APPLY_SECONDS * 1000u;
          if (lease_deadline < next) next = lease_deadline;
        } else { lease_retry = now + 1000; }
      }
      if (lease_pending && lease_retry > now && lease_retry < next) next = lease_retry;
    }
    int terminal_current = terminal_fd();
    if (terminal_watch != terminal_current) {
      if (terminal_watch >= 0) epoll_ctl(ep, EPOLL_CTL_DEL, terminal_watch, NULL);
      terminal_watch = terminal_current;
    }
    if (terminal_watch >= 0) {
      struct epoll_event event = {.events=EPOLLIN|EPOLLHUP, .data.u32=6};
      if (epoll_ctl(ep, EPOLL_CTL_MOD, terminal_watch, &event) && errno == ENOENT)
        epoll_ctl(ep, EPOLL_CTL_ADD, terminal_watch, &event);
    }
    uint64_t terminal_deadline=terminal_tick(), admin_deadline=administration_tick();
    if(terminal_deadline<next)next=terminal_deadline;
    if(admin_deadline<next)next=admin_deadline;
    uint64_t settings_deadline = settings_tick();
    if (settings_deadline < next) next = settings_deadline;
    for (unsigned r = 1; r < ROLES; r++)
      if (services[r].pid && !services[r].busy && !services[r].sessions &&
          !services[r].stopping &&
          !(r == CONFIG && (settings_busy() || wifi_busy()))) {
        uint64_t deadline = services[r].idle + 5000;
        if (now >= deadline) {
          kill(services[r].pid, SIGTERM);
          services[r].stopping = true;
        } else if (deadline < next)
          next = deadline;
      }
    for (unsigned i = 0; i < MGMT_IPC_CLIENTS; i++)
      if (clients[i].fd >= 0) {
        if (now >= clients[i].deadline)
          close_fd(&clients[i].fd);
        else if (clients[i].deadline < next)
          next = clients[i].deadline;
      }
    timer_arm(timer, next);
    struct epoll_event events[16];
    int count = epoll_wait(ep, events, 16, -1);
    if (count < 0 && errno == EINTR)
      continue;
    if (count < 0)
      break;
    for (int e = 0; e < count; e++) {
      unsigned tag = events[e].data.u32;
      if (tag == 6) {
        terminal_ready();
      } else if (tag == 1) {
        for (unsigned k = 0; k < 8; k++) {
          unsigned i;
          for (i = 0; i < MGMT_IPC_CLIENTS && clients[i].fd >= 0; i++)
            ;
          if (i == MGMT_IPC_CLIENTS) {
            int excess =
                accept4(local, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
            close_fd(&excess);
            break;
          }
          if (peer_accept(local, &clients[i], 3) < 0)
            break;
          epoll_add(ep, clients[i].fd, 100 + i, EPOLLIN | EPOLLRDHUP);
        }
      } else if (tag == 2) {
        struct signalfd_siginfo s;
        while (read(signals, &s, sizeof(s)) == sizeof(s))
          if (s.ssi_signo != SIGCHLD)
            running = false;
      } else if (tag == 3) {
        uint64_t value;
        (void)read(timer, &value, sizeof(value));
      } else if (tag == 7) {
        char events[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
        ssize_t length;
        while ((length = read(boot_watch, events, sizeof(events))) > 0) {
          for (char *p = events; p + sizeof(struct inotify_event) <= events + length;) {
            const struct inotify_event *event = (const void *)p;
            if (p + sizeof(*event) + event->len > events + length) break;
            if ((event->mask & IN_Q_OVERFLOW) ||
                (event->wd == lease_watch && event->len &&
                 (!strcmp(event->name, "udhcpd.leases") ||
                  !strcmp(event->name, "udhcpd-iot.leases") ||
                  !strcmp(event->name, "udhcpd-guest.leases")))) {
              lease_pending = true; lease_attempts = 0; lease_retry = boottime_ms() + 100;
            }
            if (event->len && !strcmp(event->name, "config-restored"))
              tailscale_network_event();
            p += sizeof(*event) + event->len;
          }
        }
      } else if (tag == 4) {
        scan_network = true;
        tailscale_network_event();
        char buffer[8192];
        for (unsigned k = 0;
             k < 8 && recv(net, buffer, sizeof(buffer), MSG_DONTWAIT) > 0; k++)
          ;
      } else if (tag == 5 && listener >= 0 && !services[WEB].pid) {
        epoll_ctl(ep, EPOLL_CTL_DEL, listener, NULL);
        for(int j=0;j<2;j++)if(tunnel_fd[j]>=0)epoll_ctl(ep,EPOLL_CTL_DEL,tunnel_fd[j],NULL);
        watching = false;
        pid_t pid = spawn(WEB, listener, origin);
        if (pid > 0) {
          services[WEB] = (struct service_state){
              .pid = pid, .busy = 1, .idle = boottime_ms()};
          roles_write(services, worker);
        }
      } else if (tag >= 100 && tag < 100 + MGMT_IPC_CLIENTS) {
        unsigned i = tag - 100;
        if (clients[i].fd < 0)
          continue;
        char input[MGMT_IPC_MAX + 1];
        int n = ipc_recv(clients[i].fd, input, sizeof(input));
        if (n == -2)
          continue;
        if (n < 0) {
          close_fd(&clients[i].fd);
          continue;
        }
        struct request r;
        if (request_parse(&r, input, (size_t)n)) {
          reply_send(clients[i].fd, "invalid", 400, "invalid_request", NULL);
          close_fd(&clients[i].fd);
          continue;
        }
        if (!strcmp(r.op, "service.state") && clients[i].role > SUPERVISOR &&
            clients[i].role < ROLES) {
          const char *const keys[] = {"busy", "sessions", "worker", "sequence"};
          uint64_t busy, sessions, w, sequence;
          if (!json_keys(&r.json, r.payload, keys, 4) &&
              !json_uint(&r.json, json_get(&r.json, r.payload, "busy"),
                         &busy) &&
              busy <= MGMT_IPC_CLIENTS &&
              !json_uint(&r.json, json_get(&r.json, r.payload, "sessions"),
                         &sessions) &&
              sessions <= MGMT_SESSIONS &&
              !json_uint(&r.json, json_get(&r.json, r.payload, "worker"), &w) &&
              w <= INT32_MAX &&
              !json_uint(&r.json, json_get(&r.json, r.payload, "sequence"),
                         &sequence)) {
            enum role who = clients[i].role;
            if (sequence <= services[who].sequence) {
              close_fd(&clients[i].fd);
              continue;
            }
            services[who].sequence = sequence;
            services[who].busy = (unsigned)busy;
            services[who].sessions = (unsigned)sessions;
            if (busy || sessions)
              services[who].stopping = false;
            services[who].idle = boottime_ms();
            /* A reported worker is accounting metadata only; never a
             * caller-controlled PID for privileged kill operations. */
            if (who == AUTH && worker != (pid_t)w) {
              worker = (pid_t)w;
              roles_write(services, worker);
            }
            reply_send(clients[i].fd, r.id, 200, NULL, "{}");
          } else
            reply_send(clients[i].fd, r.id, 400, "invalid_request", NULL);
        } else if (!strcmp(r.op, "auth.revoked") && clients[i].role == AUTH &&
                   !json_keys(&r.json, r.payload, NULL, 0)) {
          if (services[WEB].pid > 0)
            kill(services[WEB].pid, SIGUSR1);
          reply_send(clients[i].fd, r.id, 200, NULL, "{}");
        } else if (!strcmp(r.op, "service.ensure") &&
                   (clients[i].role == WEB || clients[i].role == ADMIN)) {
          const char *const keys[] = {"service"};
          char wanted[24];
          enum role role = UNAUTHORIZED;
          if (!json_keys(&r.json, r.payload, keys, 1) &&
              json_string(&r.json, json_get(&r.json, r.payload, "service"),
                          wanted, sizeof(wanted)) > 0)
            for (unsigned k = AUTH; k < ROLES; k++)
              if (!strcmp(wanted, role_names[k]))
                role = (enum role)k;
          if (role == UNAUTHORIZED)
            reply_send(clients[i].fd, r.id, 400, "invalid_request", NULL);
          else if (services[role].stopping)
            reply_send(clients[i].fd, r.id, 503, "backend_unavailable", NULL);
          else {
            if (!services[role].pid) {
              pid_t p = spawn(role, -1, NULL);
              if (p > 0) {
                services[role] = (struct service_state){
                    .pid = p, .busy = 1, .idle = boottime_ms()};
                roles_write(services, worker);
              }
            }
            reply_send(clients[i].fd, r.id, services[role].pid ? 200 : 503,
                       "backend_unavailable", "{}");
          }
        } else if ((lease_worker || !access(RUNTIME "/mgmtd/lease-resume", F_OK)) && (!strcmp(r.op,"settings.apply") || !strcmp(r.op,"wifi.apply"))) {
          reply_send(clients[i].fd, r.id, 409, "transaction_busy", NULL);
        } else if (!strncmp(r.op,"wifi.",5)) {
          wifi_request(clients[i].fd,clients[i].role,&r);
        } else if (!strncmp(r.op,"tailscale.",10) || (!strncmp(r.op,"settings.",9)||!strncmp(r.op,"terminal.",9)||!strcmp(r.op,"diagnostic.run"))) {
          platform_request(clients[i].fd,clients[i].role,&r);
        } else if (!strcmp(r.op, "process.status") &&
                   (clients[i].role == WEB || clients[i].role == ADMIN)) {
          char result[192];
          snprintf(result,sizeof(result),
                   "{\"trial\":%s,\"persistent_storage\":%s,"
                   "\"configuration_mutations\":%s,\"api_version\":1}",
                   persistent_configuration() ? "false" : "true",
                   persistent_configuration() ? "true" : "false",
                   settings_recovery_required() ? "false" : "true");
          reply_send(clients[i].fd,r.id,200,NULL,result);
        } else
          reply_send(clients[i].fd, r.id, 403, "forbidden", NULL);
        explicit_bzero(input, sizeof(input));
        close_fd(&clients[i].fd);
      }
    }
    int status;
    pid_t dead;
    while ((dead = waitpid(-1, &status, WNOHANG)) > 0) {
      if (dead == lease_worker) {
        lease_worker = 0;
        bool ok = WIFEXITED(status) && WEXITSTATUS(status) == 0;
        safe_log("policy", "lease-refresh", ok ? 200 : 500, 0);
        if (!ok && (++lease_attempts < 3 ||
                    !access(RUNTIME "/mgmtd/lease-resume", F_OK))) {
          lease_pending = true;
          lease_retry = boottime_ms() + (lease_attempts < 3 ? 1000 : 30000);
        } else if (ok) lease_attempts = 0;
        continue;
      }
      if (wifi_reaped(dead,status)) continue;
      if (settings_reaped(dead,status)) {
        wifi_publish_status();
        continue;
      }
      if (terminal_reaped(dead,status)) continue;
      for (unsigned r = 1; r < ROLES; r++)
        if (services[r].pid == dead) {
          services[r] = (struct service_state){0};
          if (r == CONFIG) settings_configd_died();
          if (r == AUTH) {
            worker = 0;
            if (services[WEB].pid)
              kill(services[WEB].pid, SIGKILL);
          }
          roles_write(services, worker);
          safe_log("mgmtd", "service_exit", (unsigned)r, 0);
        }
    }
  }
  if (lease_worker) { kill(lease_worker, SIGKILL); while (waitpid(lease_worker, NULL, 0) < 0 && errno == EINTR) {} }
  terminal_shutdown();
  settings_shutdown();
  wifi_shutdown();
  for (unsigned r = 1; r < ROLES; r++)
    if (services[r].pid > 0)
      kill(services[r].pid, SIGKILL);
  while (waitpid(-1, NULL, 0) > 0 || errno == EINTR)
    ;
  close_fd(&lock);
  return 0;
}

struct counter {
  const char *id, *name;
  unsigned index;
  uint64_t rx, tx;
  bool present, carrier, carrier_valid, up, previous;
  const char *duplex;
  double rx_rate, tx_rate;
  bool rate_valid;
  long mtu, speed;
  char address[INET_ADDRSTRLEN];
  bool counters_valid;
  unsigned long long rx_errors,tx_errors,rx_drops,tx_drops;
};
struct cpu_sample {
  uint64_t total, idle, user, system;
  bool previous, valid, present;
  double usage, user_percent, system_percent;
};
static struct {
  uint64_t previous_ms, cpu_total, cpu_idle;
  bool cpu_previous;
  double cpu_usage;
  bool cpu_valid;
  uint64_t total, available;
  double load;
  double loads[3];
  bool loads_valid;
  struct cpu_sample cpus[17];
  uint64_t memory[9];
  unsigned memory_fields;
  long temperature, frequency, rlx_khz, rlx_permille;
  struct counter interface[8];
  char wan[16];
} telemetry;
/* Use the normal telemetry cadence. Never treat an enabled PLL as load.
 * An absent attribute or invalid reading stays unknown, including on older BSPs. */
static long rlx_read(unsigned index, const char *attr, long max) {
  char path[128], text[32], *end;
  snprintf(path, sizeof(path), "/sys/class/hwmon/hwmon%u/rlx5281_%s", index, attr);
  if (read_small(path, text, sizeof(text)) <= 0 || text[0] < '0' || text[0] > '9')
    return -1;
  long value = strtol(text, &end, 10);
  return (*end && strcmp(end, "\n")) || value < 0 || value > max ? -1 : value;
}

static void sample_read(void) {
  uint64_t now = boottime_ms(), elapsed = now - telemetry.previous_ms;
  char buf[4096];
  telemetry.temperature = telemetry.frequency = -1;
  telemetry.rlx_khz = telemetry.rlx_permille = -1;
  telemetry.cpu_valid = false;
  telemetry.memory_fields = 0;
  telemetry.loads_valid = false;
  for (unsigned c = 0; c < 17; c++) {
    if (!telemetry.cpus[c].present)
      telemetry.cpus[c].previous = false;
    telemetry.cpus[c].present = false;
  }
  if (!telemetry.interface[0].id) {
    const char *const ids[] = {"lan",  "wan",  "lan1",    "lan2",
                               "lan3", "lan4", "wifi_2g", "wifi_5g"},
                      *const names[] = {"br0",    "eth0.8", "eth0.2", "eth0.3",
                                        "eth0.4", "eth0.5", "wlan1",  "wlan0"};
    for (unsigned i = 0; i < 8; i++) {
      telemetry.interface[i].id = ids[i];
      telemetry.interface[i].name = names[i];
    }
  }
  if (read_small("/run/wan_iface", buf, sizeof(buf)) > 0) {
    buf[strcspn(buf, "\r\n")] = 0;
    if (!strcmp(buf, "nas0") ||
        (strlen(buf) == 6 && !strncmp(buf, "eth0.", 5) && buf[5] >= '2' &&
         buf[5] <= '9')) {
      snprintf(telemetry.wan, sizeof(telemetry.wan), "%.15s", buf);
      telemetry.interface[1].name = telemetry.wan;
    }
  }
  if (read_small("/proc/stat", buf, sizeof(buf)) > 0) {
    char *save;
    for (char *line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
      unsigned slot = 0, id;
      char *values;
      if (!strncmp(line, "cpu ", 4))
        values = line + 4;
      else if (!strncmp(line, "cpu", 3) && sscanf(line + 3, "%u", &id) == 1 &&
               id < 16 && (values = strchr(line, ' ')))
        slot = id + 1;
      else
        continue;
      unsigned long long v[8] = {0};
      if (sscanf(values, "%llu %llu %llu %llu %llu %llu %llu %llu", v, v + 1,
                 v + 2, v + 3, v + 4, v + 5, v + 6, v + 7) < 4)
        continue;
      struct cpu_sample *c = &telemetry.cpus[slot];
      uint64_t total = 0;
      for (unsigned i = 0; i < 8; i++)
        total += v[i];
      uint64_t idle = v[3] + v[4], user = v[0] + v[1],
               system = v[2] + v[5] + v[6];
      c->valid = c->previous && total > c->total && idle >= c->idle &&
                 idle - c->idle <= total - c->total && user >= c->user &&
                 system >= c->system;
      if (c->valid) {
        double scale = 100.0 / (double)(total - c->total);
        c->usage = (double)((total - c->total) - (idle - c->idle)) * scale;
        c->user_percent = (double)(user - c->user) * scale;
        c->system_percent = (double)(system - c->system) * scale;
      }
      c->total = total;
      c->idle = idle;
      c->user = user;
      c->system = system;
      c->previous = c->present = true;
      if (!slot) {
        telemetry.cpu_valid = c->valid;
        telemetry.cpu_usage = c->usage;
      }
    }
  }
  if (read_small("/proc/meminfo", buf, sizeof(buf)) > 0) {
    char *save;
    for (char *l = strtok_r(buf, "\n", &save); l;
         l = strtok_r(NULL, "\n", &save)) {
      unsigned long long n;
      const char *const fields[] = {"MemTotal:", "MemAvailable:", "MemFree:",
                                    "Cached:",   "SReclaimable:", "Active:",
                                    "Slab:",     "SwapTotal:",    "SwapFree:"};
      for (unsigned i = 0; i < 9; i++)
        if (!strncmp(l, fields[i], strlen(fields[i])) &&
            sscanf(l + strlen(fields[i]), "%llu", &n) == 1 &&
            n <= UINT64_MAX / 1024) {
          telemetry.memory[i] = n * 1024;
          telemetry.memory_fields |= 1u << i;
        }
      if (sscanf(l, "MemTotal: %llu kB", &n) == 1)
        telemetry.total = n * 1024;
      if (sscanf(l, "MemAvailable: %llu kB", &n) == 1)
        telemetry.available = n * 1024;
    }
  }
  if (read_small("/proc/loadavg", buf, sizeof(buf)) > 0) {
    telemetry.loads_valid =
        sscanf(buf, "%lf %lf %lf", telemetry.loads, telemetry.loads + 1,
               telemetry.loads + 2) == 3;
    for (unsigned i = 0; i < 3; i++)
      if (!isfinite(telemetry.loads[i]) || telemetry.loads[i] < 0)
        telemetry.loads_valid = false;
    telemetry.load = telemetry.loads[0];
  }
  for (unsigned i = 0; i < 8; i++) {
    char path[128], name[48], value[48];
    snprintf(path, sizeof(path), "/sys/class/hwmon/hwmon%u/name", i);
    if (read_small(path, name, sizeof(name)) > 0 &&
        !strcmp(name, "rtl9607c\n")) {
      telemetry.rlx_khz = rlx_read(i, "clock_khz", 1625000);
      if (telemetry.rlx_khz > 0)
        telemetry.rlx_permille = rlx_read(i, "usage_permille", 1000);
      snprintf(path, sizeof(path), "/sys/class/hwmon/hwmon%u/temp1_input", i);
      if (read_small(path, value, sizeof(value)) > 0) {
        char *end;
        long n = strtol(value, &end, 10);
        if (end != value && (*end == 0 || *end == '\n') && n >= -100000 &&
            n <= 250000)
          telemetry.temperature = n;
      }
      snprintf(path, sizeof(path), "/sys/class/hwmon/hwmon%u/cpu_frequency_khz", i);
      if (read_small(path, value, sizeof(value)) > 0) {
        char *end;
        long n = strtol(value, &end, 10);
        if (end != value && (*end == 0 || *end == '\n') && n > 0 && n <= 2000000)
          telemetry.frequency = n;
      }
      break;
    }
  }
  if (read_small("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", buf,
                 sizeof(buf)) > 0) {
    char *end;
    long n = strtol(buf, &end, 10);
    if (end != buf && (*end == 0 || *end == '\n') && n > 0 && n <= 10000000)
      telemetry.frequency = n;
  }
  for (unsigned i = 0; i < 8; i++) {
    struct counter *c = &telemetry.interface[i];
    char path[160], value[64];
    unsigned index = 0;
    snprintf(path, sizeof(path), "/sys/class/net/%s/ifindex", c->name);
    if (read_small(path, value, sizeof(value)) > 0)
      index = (unsigned)strtoul(value, NULL, 10);
    bool existed = c->present;
    c->present = index != 0;
    uint64_t rx = 0, tx = 0;
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/rx_bytes",
             c->name);
    if (read_small(path, value, sizeof(value)) > 0)
      rx = strtoull(value, NULL, 10);
    snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/tx_bytes",
             c->name);
    if (read_small(path, value, sizeof(value)) > 0)
      tx = strtoull(value, NULL, 10);
    c->rate_valid = existed && c->present && index == c->index && elapsed > 0 &&
                    rx >= c->rx && tx >= c->tx;
    if (c->rate_valid) {
      c->rx_rate = (double)(rx - c->rx) * 1000.0 / (double)elapsed;
      c->tx_rate = (double)(tx - c->tx) * 1000.0 / (double)elapsed;
    }
    c->rx = rx;
    c->tx = tx;
    c->index = index;
    c->address[0] = 0;
    c->counters_valid = false;
    c->mtu = c->speed = -1;
    snprintf(path, sizeof(path), "/sys/class/net/%s/mtu", c->name);
    if (read_small(path, value, sizeof(value)) > 0) {
      char *end;
      long n = strtol(value, &end, 10);
      if (end != value && (*end == 0 || *end == '\n') && n >= 68 && n <= 65535)
        c->mtu = n;
    }
    snprintf(path, sizeof(path), "/sys/class/net/%s/carrier", c->name);
    c->carrier_valid = read_small(path, value, sizeof(value)) > 0 &&
                       (value[0] == '0' || value[0] == '1');
    c->carrier = c->carrier_valid && value[0] == '1';
    c->duplex = NULL;
    if (c->carrier) {
      snprintf(path, sizeof(path), "/sys/class/net/%s/speed", c->name);
      if (read_small(path, value, sizeof(value)) > 0) {
        char *end;
        long n = strtol(value, &end, 10);
        if (end != value && (*end == 0 || *end == '\n') && n > 0 && n <= 1000000)
          c->speed = n;
      }
      if (c->speed > 0) {
        snprintf(path, sizeof(path), "/sys/class/net/%s/duplex", c->name);
        if (read_small(path, value, sizeof(value)) > 0) {
          value[strcspn(value, "\r\n")] = 0;
          if (!strcmp(value, "full")) c->duplex = "full";
          if (!strcmp(value, "half")) c->duplex = "half";
        }
      }
    }
    snprintf(path, sizeof(path), "/sys/class/net/%s/flags", c->name);
    c->up = read_small(path, value, sizeof(value)) > 0 &&
            (strtoul(value, NULL, 0) & IFF_UP);
  }
  struct ifaddrs *addresses;
  if (!getifaddrs(&addresses)) {
    for (struct ifaddrs *a = addresses; a; a = a->ifa_next)
      if (a->ifa_addr && a->ifa_addr->sa_family == AF_INET)
        for (unsigned i = 0; i < 8; i++)
          if (!strcmp(a->ifa_name, telemetry.interface[i].name))
            inet_ntop(AF_INET, &((struct sockaddr_in *)a->ifa_addr)->sin_addr,
                      telemetry.interface[i].address,
                      sizeof(telemetry.interface[i].address));
    freeifaddrs(addresses);
  }
  /* A physical bridge member has no address of its own. Its client IPs
   * come from the FDB-backed inventory. Avoid replicating br0 on each jack.
   * Read link counters in one pass without any vendor ring/register dumps. */
  if(read_small("/proc/net/dev",buf,sizeof(buf))>0){
    char *line=buf, *end;
    while((end=strchr(line,'\n'))){
      *end=0;
      char name[IFNAMSIZ];
      unsigned long long rx_e,rx_d,tx_e,tx_d;
      if(sscanf(line," %15[^:]: %*s %*s %llu %llu %*s %*s %*s %*s %*s %*s %llu %llu",
                name,&rx_e,&rx_d,&tx_e,&tx_d)==5){
        for(unsigned i=1;i<=5;i++){
          struct counter *c=&telemetry.interface[i];
          if(strcmp(c->name,name))continue;
          c->rx_errors=rx_e;c->tx_errors=tx_e;
          c->rx_drops=rx_d;c->tx_drops=tx_d;
          c->counters_valid=true;
        }
      }
      line=end+1;
    }
  }
  telemetry.previous_ms = now;
}
int sample_json(char *out, size_t cap, unsigned kind) {
  if (kind == 5) return inventory_json(out, cap);
  uint64_t now = boottime_ms();
  if (!telemetry.previous_ms || now - telemetry.previous_ms >= MGMT_SAMPLE_MS)
    sample_read();
  struct buffer b;
  buffer_init(&b, out, cap);
  if (kind == 3) {
    char modules[8192];
    bool fc = read_small("/proc/modules", modules, sizeof(modules)) > 0 &&
              (!strncmp(modules, "rtk_fc ", 7) || strstr(modules, "\nrtk_fc "));
    buffer_printf(
        &b,
        "{\"api_version\":1,\"trial\":%s,\"persistent_storage\":%s,"
        "\"telemetry\":{\"sse\":true},\"network\":{\"firewall_configuration\":"
        "true,\"hardware_flow_cache\":{\"module_detected\":%s,\"safe_"
        "invalidation_supported\":false}},\"authentication\":{\"password_kdf\":"
        "\"argon2id\",\"password_change\":%s},\"terminal\":{\"enabled\":"
        "false}}",
        persistent_configuration() ? "false" : "true",
        persistent_configuration() ? "true" : "false",
        fc ? "true" : "false", persistent_configuration() ? "true" : "false");
    return b.failed ? -1 : (int)b.used;
  }
  if (kind == 0) {
    struct utsname u;
    uname(&u);
    buffer_printf(&b, "{\"device\":{\"platform\":\"%s\",\"firmware_version\":",
                  mgmt_test ? "HOST TEST" : "RTL9607C");
    buffer_string(&b, u.release);
    buffer_printf(&b, ",\"uptime_seconds\":%llu},\"cpu\":{\"usage_percent\":",
                  (unsigned long long)(now / 1000));
    if (telemetry.cpu_valid)
      buffer_printf(&b, "%.2f", telemetry.cpu_usage);
    else
      buffer_printf(&b, "null");
    buffer_printf(
        &b,
        ",\"load_1m\":%.2f},\"memory\":{\"total_bytes\":%llu,\"available_"
        "bytes\":%llu},\"network\":{\"wan_link\":\"%s\",\"lan_link\":\"%s\"}}",
        telemetry.load, (unsigned long long)telemetry.total,
        (unsigned long long)telemetry.available,
        telemetry.interface[1].carrier ? "up" : "down",
        telemetry.interface[0].carrier ? "up" : "down");
    return b.failed ? -1 : (int)b.used;
  }
  if (kind == 1) {
    time_t wall = time(NULL);
    struct tm tm;
    char when[40] = "";
    if (gmtime_r(&wall, &tm))
      strftime(when, sizeof(when), "%Y-%m-%dT%H:%M:%SZ", &tm);
    buffer_printf(&b, "{\"sample_time\":");
    buffer_string(&b, when);
    buffer_printf(&b,
                  ",\"sample_boottime_ms\":%llu,\"uptime_seconds\":%llu,\"cpu_"
                  "usage_percent\":",
                  (unsigned long long)telemetry.previous_ms,
                  (unsigned long long)(now / 1000));
    if (telemetry.cpu_valid)
      buffer_printf(&b, "%.2f", telemetry.cpu_usage);
    else
      buffer_printf(&b, "null");
    buffer_printf(&b, ",\"cpu_user_percent\":");
    if (telemetry.cpu_valid)
      buffer_printf(&b, "%.2f", telemetry.cpus[0].user_percent);
    else
      buffer_printf(&b, "null");
    buffer_printf(&b, ",\"cpu_system_percent\":");
    if (telemetry.cpu_valid)
      buffer_printf(&b, "%.2f", telemetry.cpus[0].system_percent);
    else
      buffer_printf(&b, "null");
    buffer_printf(&b, ",\"cpus\":[");
    unsigned core = 0;
    for (unsigned i = 1; i < 17; i++)
      if (telemetry.cpus[i].present) {
        if (core++)
          buffer_printf(&b, ",");
        buffer_printf(&b, "{\"id\":%u,\"usage_percent\":", i - 1);
        if (telemetry.cpus[i].valid)
          buffer_printf(&b, "%.2f", telemetry.cpus[i].usage);
        else
          buffer_printf(&b, "null");
        buffer_printf(&b, "}");
      }
    buffer_printf(&b, "],\"rlx5281\":");
    if (telemetry.rlx_khz < 0) {
      buffer_printf(&b, "null");
    } else {
      buffer_printf(&b, "{\"enabled\":%s,\"clock_khz\":%ld,\"usage_percent\":",
                    telemetry.rlx_khz ? "true" : "false", telemetry.rlx_khz);
      if (telemetry.rlx_permille >= 0)
        buffer_printf(&b, "%.1f", telemetry.rlx_permille / 10.0);
      else
        buffer_printf(&b, "null");
      buffer_printf(&b, "}");
    }
    buffer_printf(&b, ",\"load_averages\":[");
    for (unsigned i = 0; i < 3; i++) {
      if (i)
        buffer_printf(&b, ",");
      if (telemetry.loads_valid)
        buffer_printf(&b, "%.2f", telemetry.loads[i]);
      else
        buffer_printf(&b, "null");
    }
    buffer_printf(&b, "],");
    const char *const keys[] = {
        "memory_total_bytes",       "memory_available_bytes",
        "memory_free_bytes",        "memory_cached_bytes",
        "memory_reclaimable_bytes", "memory_active_bytes",
        "memory_slab_bytes",        "swap_total_bytes",
        "swap_free_bytes"};
    for (unsigned i = 0; i < 9; i++) {
      buffer_printf(&b, "\"%s\":", keys[i]);
      if (telemetry.memory_fields & (1u << i))
        buffer_printf(&b, "%llu", (unsigned long long)telemetry.memory[i]);
      else
        buffer_printf(&b, "null");
      buffer_printf(&b, ",");
    }
    buffer_printf(&b, "\"soc_temperature_millicelsius\":");
    if (telemetry.temperature != -1)
      buffer_printf(&b, "%ld", telemetry.temperature);
    else
      buffer_printf(&b, "null");
    buffer_printf(&b, ",\"cpu_frequency_khz\":");
    if (telemetry.frequency > 0)
      buffer_printf(&b, "%ld", telemetry.frequency);
    else
      buffer_printf(&b, "null");
    buffer_printf(&b, ",");
  } else
    buffer_printf(&b, "{");
  buffer_printf(&b, "\"interfaces\":[");
  unsigned emitted = 0;
  for (unsigned i = 0; i < 8; i++) {
    struct counter *c = &telemetry.interface[i];
    if (!c->present)
      continue;
    if (emitted++)
      buffer_printf(&b, ",");
    buffer_printf(&b,
                  "{\"id\":\"%s\",\"name\":\"%s\",\"admin_up\":%s,\"carrier\":%"
                  "s,\"rx_bytes\":%"
                  "llu,\"tx_bytes\":%llu,\"rx_bytes_per_second\":",
                  c->id, c->name, c->up ? "true" : "false",
                  !c->carrier_valid ? "null" : c->carrier ? "true" : "false", (unsigned long long)c->rx,
                  (unsigned long long)c->tx);
    if (c->rate_valid)
      buffer_printf(&b, "%.0f", c->rx_rate);
    else
      buffer_printf(&b, "null");
    buffer_printf(&b, ",\"tx_bytes_per_second\":");
    if (c->rate_valid)
      buffer_printf(&b, "%.0f", c->tx_rate);
    else
      buffer_printf(&b, "null");
    buffer_printf(&b, ",\"ipv4_address\":");
    if (*c->address)
      buffer_string(&b, c->address);
    else
      buffer_printf(&b, "null");
    buffer_printf(&b, ",\"ipv4_source\":%s", *c->address ? "\"interface\"" : "null");
    if(c->counters_valid)
      buffer_printf(&b,",\"rx_errors\":%llu,\"tx_errors\":%llu,\"rx_drops\":%llu,\"tx_drops\":%llu",
                    c->rx_errors,c->tx_errors,c->rx_drops,c->tx_drops);
    buffer_printf(&b, ",\"mtu\":");
    if (c->mtu > 0)
      buffer_printf(&b, "%ld", c->mtu);
    else
      buffer_printf(&b, "null");
    buffer_printf(&b, ",\"duplex\":");
    if (c->duplex) buffer_string(&b, c->duplex);
    else buffer_printf(&b, "null");
    buffer_printf(&b, ",\"speed_mbps\":");
    if (c->speed > 0)
      buffer_printf(&b, "%ld", c->speed);
    else
      buffer_printf(&b, "null");
    buffer_printf(&b, "}");
  }
  buffer_printf(&b, "]}");
  return b.failed ? -1 : (int)b.used;
}
static int config_result(char *out, size_t cap) {
  char address[INET_ADDRSTRLEN];
  unsigned prefix = 0;
  bool valid = !lan_address(address, sizeof(address), &prefix);
  unsigned char hash[32];
  char hex[65], basis[80];
  snprintf(basis, sizeof(basis), "%s/%u", valid ? address : "unavailable",
           prefix);
  SHA256((unsigned char *)basis, strlen(basis), hash);
  hex_encode(hash, 32, hex);
  struct buffer b;
  buffer_init(&b, out, cap);
  buffer_printf(&b,
                "{\"revision\":\"r-%.16s\",\"trial\":%s,\"persistent\":%s,"
                "\"network\":{\"lan\":{\"ipv4\":{\"address\":",
                hex, persistent_configuration() ? "false" : "true",
                persistent_configuration() ? "true" : "false");
  if (valid)
    buffer_string(&b, address);
  else
    buffer_printf(&b, "null");
  buffer_printf(&b, ",\"prefix_length\":%u}}}}", prefix);
  return b.failed ? -1 : (int)b.used;
}
static int backend_loop(bool config) {
  enum role role = config ? CONFIG : STATS;
  if (drop_identity(role))
    return 1;
  int ep = epoll_create1(EPOLL_CLOEXEC), listener = ipc_listen(role),
      signals = signal_fd(), timer = timer_fd(0);
  if (ep < 0 || listener < 0 || signals < 0 || timer < 0)
    return 1;
  struct ipc_client clients[MGMT_IPC_CLIENTS];
  bool subscribed[MGMT_IPC_CLIENTS] = {0};
  char subscription_ids[MGMT_IPC_CLIENTS][49] = {{0}};
  for (unsigned i = 0; i < MGMT_IPC_CLIENTS; i++)
    clients[i].fd = -1;
  epoll_add(ep, listener, 1, EPOLLIN);
  epoll_add(ep, signals, 2, EPOLLIN);
  epoll_add(ep, timer, 3, EPOLLIN);
  activity(0, 0, 0);
  bool running = true;
  uint64_t sample_deadline = UINT64_MAX;
  while (running) {
    struct epoll_event events[16];
    int count = epoll_wait(ep, events, 16, -1);
    if (count < 0 && errno == EINTR)
      continue;
    if (count < 0)
      break;
    for (int e = 0; e < count; e++) {
      unsigned tag = events[e].data.u32;
      if (tag == 1) {
        for (unsigned k = 0; k < 8; k++) {
          unsigned i;
          for (i = 0; i < MGMT_IPC_CLIENTS && clients[i].fd >= 0; i++)
            ;
          if (i == MGMT_IPC_CLIENTS) {
            int excess =
                accept4(listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
            close_fd(&excess);
            break;
          }
          if (peer_accept(listener, &clients[i], 3) < 0)
            break;
          subscribed[i] = false;
          epoll_add(ep, clients[i].fd, 100 + i, EPOLLIN | EPOLLRDHUP);
        }
      } else if (tag == 2) {
        struct signalfd_siginfo s;
        while (read(signals, &s, sizeof(s)) == sizeof(s))
          if (s.ssi_signo != SIGCHLD) {
            unsigned busy = 0;
            for (unsigned k = 0; k < MGMT_IPC_CLIENTS; k++)
              busy += clients[k].fd >= 0;
            if (busy)
              activity(busy, 0, 0);
            else
              running = false;
          }
      } else if (tag == 3) {
        uint64_t v;
        (void)read(timer, &v, sizeof(v));
      } else if (tag >= 100 && tag < 100 + MGMT_IPC_CLIENTS) {
        unsigned i = tag - 100;
        if (clients[i].fd < 0)
          continue;
        char buf[MGMT_IPC_MAX + 1];
        int n = ipc_recv(clients[i].fd, buf, sizeof(buf));
        if (n == -2)
          continue;
        if (n < 0) {
          close_fd(&clients[i].fd);
          subscribed[i] = false;
          continue;
        }
        struct request r;
        if (request_parse(&r, buf, (size_t)n)) {
          reply_send(clients[i].fd, "invalid", 400, "invalid_request", NULL);
          close_fd(&clients[i].fd);
          continue;
        }
        if (clients[i].role != WEB && clients[i].role != ADMIN) {
          reply_send(clients[i].fd, r.id, 403, "forbidden", NULL);
          close_fd(&clients[i].fd);
          continue;
        }
        char result[MGMT_IPC_MAX-512];
        if (config && (!strncmp(r.op,"wifi.",5)||!strncmp(r.op,"tailscale.",10)||(!strncmp(r.op,"settings.",9)||!strncmp(r.op,"terminal.",9)||!strcmp(r.op,"diagnostic.run")))) {
          const char *const keys[]={"token","csrf","data"};
          char payload[MGMT_IPC_MAX-512],authpayload[256],authreply[1024],token[65],csrf[65];
          bool mutation=strcmp(r.op,"wifi.status")&&strcmp(r.op,"tailscale.status")&&strcmp(r.op,"settings.read")&&strcmp(r.op,"settings.status");
          int tokenlen=json_string(&r.json,json_get(&r.json,r.payload,"token"),token,sizeof(token));
          int csrflen=json_string(&r.json,json_get(&r.json,r.payload,"csrf"),csrf,sizeof(csrf));
          unsigned char decoded[32];
          if(json_keys(&r.json,r.payload,keys,3)||tokenlen!=64||hex_decode(token,32,decoded)||
             csrflen<0||(mutation&&(csrflen!=64||hex_decode(csrf,32,decoded)))) {
            reply_send(clients[i].fd,r.id,400,"invalid_request",NULL);
          } else {
            snprintf(authpayload,sizeof(authpayload),mutation?"{\"token\":\"%s\",\"csrf\":\"%s\"}":"{\"token\":\"%s\"}",token,csrf);
            int got=ipc_rpc(AUTH,mutation?"session.authorize":"session.validate",authpayload,authreply,sizeof(authreply),500);
            struct json j;uint64_t status=503;
            if(got>0&&!json_parse(&j,authreply,(size_t)got))(void)json_uint(&j,json_get(&j,0,"status"),&status);
            size_t length=(size_t)(r.json.t[r.payload].end-r.json.t[r.payload].start);
            if(status!=200) reply_send(clients[i].fd,r.id,(unsigned)status,"invalid_session_or_csrf",NULL);
            else if(length>=sizeof(payload)) reply_send(clients[i].fd,r.id,413,"invalid_request",NULL);
            else {
              memcpy(payload,buf+r.json.t[r.payload].start,length);payload[length]=0;
              char answer[MGMT_IPC_MAX+1];got=ipc_rpc(SUPERVISOR,r.op,payload,answer,sizeof(answer),4000);
              status=503;
              if(got>0&&!json_parse(&j,answer,(size_t)got)&&!json_uint(&j,json_get(&j,0,"status"),&status)) {
                int result=json_get(&j,0,"result"),error=json_get(&j,0,"error");char code[80]="backend_unavailable";
                if(status<300&&result>=0&&(size_t)(j.t[result].end-j.t[result].start)<sizeof(answer)) {
                  int start=j.t[result].start,len=j.t[result].end-start;
                  memmove(answer,answer+start,(size_t)len);answer[len]=0;
                  reply_send(clients[i].fd,r.id,(unsigned)status,NULL,answer);
                } else {
                  (void)json_string(&j,json_get(&j,error,"code"),code,sizeof(code));
                  reply_send(clients[i].fd,r.id,(unsigned)status,code,NULL);
                }
              } else reply_send(clients[i].fd,r.id,503,!strcmp(r.op,"settings.read")?"settings_backend_unavailable":"wifi_guardian_unavailable",NULL);
              explicit_bzero(answer,sizeof(answer));
            }
          }
          explicit_bzero(token,sizeof(token));explicit_bzero(csrf,sizeof(csrf));explicit_bzero(payload,sizeof(payload));explicit_bzero(authpayload,sizeof(authpayload));explicit_bzero(authreply,sizeof(authreply));
        } else if (config) {
          const char *const keys[] = {"token", "csrf", "mutation"};
          char token[65], csrf[65];
          uint64_t mutation;
          unsigned char decoded[32];
          if (json_keys(&r.json, r.payload, keys, 3) ||
              json_string(&r.json, json_get(&r.json, r.payload, "token"), token,
                          sizeof(token)) != 64 ||
              json_string(&r.json, json_get(&r.json, r.payload, "csrf"), csrf,
                          sizeof(csrf)) < 0 ||
              json_uint(&r.json, json_get(&r.json, r.payload, "mutation"),
                        &mutation) ||
              mutation > 1 ||
              mutation != (uint64_t)(strcmp(r.op, "config.get") &&
                                     strcmp(r.op, "config.status")) ||
              hex_decode(token, 32, decoded) ||
              (mutation && hex_decode(csrf, 32, decoded)))
            reply_send(clients[i].fd, r.id, 400, "invalid_request", NULL);
          else {
            char payload[256], authreply[1024];
            snprintf(payload, sizeof(payload),
                     mutation ? "{\"token\":\"%s\",\"csrf\":\"%s\"}"
                              : "{\"token\":\"%s\"}",
                     token, csrf);
            int got = ipc_rpc(
                AUTH, mutation ? "session.authorize" : "session.validate",
                payload, authreply, sizeof(authreply), 200);
            struct json j;
            uint64_t status = 503;
            if (got > 0 && !json_parse(&j, authreply, (size_t)got))
              (void)json_uint(&j, json_get(&j, 0, "status"), &status);
            if (status != 200)
              reply_send(clients[i].fd, r.id, (unsigned)status,
                         status == 401   ? "invalid_session"
                         : status == 403 ? "csrf_failed"
                                         : "authentication_unavailable",
                         NULL);
            else if (!strcmp(r.op, "config.get")) {
              if (config_result(result, sizeof(result)) < 0)
                reply_send(clients[i].fd, r.id, 500, "internal_error", NULL);
              else
                reply_send(clients[i].fd, r.id, 200, NULL, result);
            } else if (!strcmp(r.op, "config.prepare") ||
                       !strcmp(r.op, "config.apply") ||
                       !strcmp(r.op, "config.confirm") ||
                       !strcmp(r.op, "config.rollback"))
              reply_send(clients[i].fd, r.id, 503,
                         "persistent_storage_unavailable", NULL);
            else if (!strcmp(r.op, "config.status"))
              reply_send(clients[i].fd, r.id, 404, "transaction_not_found",
                         NULL);
            else
              reply_send(clients[i].fd, r.id, 400, "unknown_operation", NULL);
            explicit_bzero(authreply, sizeof(authreply));
            explicit_bzero(payload, sizeof(payload));
          }
          explicit_bzero(token, sizeof(token));
          explicit_bzero(csrf, sizeof(csrf));
        } else {
          unsigned kind = !strcmp(r.op, "system.summary")        ? 0
                          : !strcmp(r.op, "telemetry.snapshot")  ? 1
                          : !strcmp(r.op, "network.interfaces")  ? 2
                          : !strcmp(r.op, "system.capabilities") ? 3
                          : !strcmp(r.op, "telemetry.subscribe") ? 4
                          : !strcmp(r.op, "ui.state")            ? 5
                                                                 : 99;
          if (kind == 99 || json_keys(&r.json, r.payload, NULL, 0))
            reply_send(clients[i].fd, r.id, 400, "invalid_request", NULL);
          else if (sample_json(result, sizeof(result), kind == 4 ? 1 : kind) <
                   0)
            reply_send(clients[i].fd, r.id, 500, "internal_error", NULL);
          else {
            reply_send(clients[i].fd, r.id, 200, NULL, result);
            if (kind == 4) {
              snprintf(subscription_ids[i], sizeof(subscription_ids[i]), "%s",
                       r.id);
              subscribed[i] = true;
              clients[i].deadline = 0;
              sample_deadline = boottime_ms() + MGMT_SAMPLE_MS;
            }
          }
        }
        explicit_bzero(buf, sizeof(buf));
        if (!subscribed[i])
          close_fd(&clients[i].fd);
      }
    }
    uint64_t now = boottime_ms(), next = UINT64_MAX;
    unsigned active = 0;
    for (unsigned i = 0; i < MGMT_IPC_CLIENTS; i++)
      if (clients[i].fd >= 0) {
        if (subscribed[i])
          active++;
        else if (now >= clients[i].deadline)
          close_fd(&clients[i].fd);
        else if (clients[i].deadline < next)
          next = clients[i].deadline;
      }
    if (active) {
      if (now >= sample_deadline) {
        char result[MGMT_IPC_MAX-512];
        if (sample_json(result, sizeof(result), 1) >= 0)
          for (unsigned i = 0; i < MGMT_IPC_CLIENTS; i++)
            if (clients[i].fd >= 0 && subscribed[i] &&
                reply_send(clients[i].fd, subscription_ids[i], 200, NULL,
                           result)) {
              close_fd(&clients[i].fd);
              subscribed[i] = false;
            }
        sample_deadline = now + MGMT_SAMPLE_MS;
      }
      if (sample_deadline < next)
        next = sample_deadline;
    } else
      sample_deadline = UINT64_MAX;
    unsigned busy = 0;
    for (unsigned i = 0; i < MGMT_IPC_CLIENTS; i++)
      busy += clients[i].fd >= 0;
    activity(busy, 0, 0);
    timer_arm(timer, next);
  }
  return 0;
}
int statsd_main(void) { return backend_loop(false); }
int configd_main(void) { return backend_loop(true); }
