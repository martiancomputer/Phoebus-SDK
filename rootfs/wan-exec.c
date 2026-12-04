/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Event-driven physical-WAN gate for foreground Internet clients. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <unistd.h>
#include <time.h>

static bool valid_interface(const char *s)
{
    size_t n = strlen(s);
    return n && n < IFNAMSIZ && strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == n;
}
static void interface_name(char name[IFNAMSIZ])
{
    strcpy(name, "eth0.8");
    int fd = open("/run/wan_iface", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd >= 0) {
        char text[IFNAMSIZ + 2];
        ssize_t n = read(fd, text, sizeof(text) - 1);
        close(fd);
        if (n > 0) {
            text[n] = 0; text[strcspn(text, "\r\n")] = 0;
            if (valid_interface(text)) strcpy(name, text);
        }
    }
}
static bool carrier(int ctl, const char *name)
{
    struct ifreq request = {0};
    if (!valid_interface(name)) return false;
    strcpy(request.ifr_name, name);
    if (ioctl(ctl, SIOCGIFFLAGS, &request) || !(request.ifr_flags & IFF_UP)) return false;
    struct ethtool_value link = {.cmd = ETHTOOL_GLINK};
    request.ifr_data = (void *)&link;
    if (!ioctl(ctl, SIOCETHTOOL, &request)) return link.data == 1;
    char path[96], value[3] = {0};
    snprintf(path,sizeof(path),"/sys/class/net/%s/carrier",name);
    int fd = open(path,O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    ssize_t n = read(fd,value,sizeof(value));
    close(fd);
    return n == 2 && value[0] == '1' && value[1] == '\n';
}
static void arm(int fd, unsigned seconds)
{
    struct itimerspec timer = {.it_value = {.tv_sec = seconds}};
    if (timerfd_settime(fd, 0, &timer, NULL)) { perror("wan-exec: timer"); exit(111); }
}
static void stop_group(pid_t child, int signal)
{
    if (child > 0) (void)kill(-child, signal);
}
int main(int argc, char **argv)
{
    const char *fixed = NULL;
    int arg = 1;
    if (argc > 3 && !strcmp(argv[arg], "--interface")) { fixed = argv[arg+1]; arg += 2; }
    if (arg < argc && !strcmp(argv[arg], "--")) arg++;
    if (arg == argc || argv[arg][0] != '/' || (fixed && !valid_interface(fixed))) {
        fputs("usage: wan-exec [--interface IFNAME] -- /absolute/program [args...]\n", stderr);
        return 2;
    }
    sigset_t signals, original;
    sigemptyset(&signals);
    sigaddset(&signals, SIGCHLD); sigaddset(&signals, SIGTERM);
    sigaddset(&signals, SIGINT); sigaddset(&signals, SIGHUP);
    if (sigprocmask(SIG_BLOCK, &signals, &original)) return 111;
    int signalfd_ = signalfd(-1, &signals, SFD_CLOEXEC | SFD_NONBLOCK);
    int timer = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
    int netlink = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
    int ctl = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int watch = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    struct sockaddr_nl address = {.nl_family = AF_NETLINK, .nl_groups = RTMGRP_LINK};
    if (signalfd_ < 0 || timer < 0 || netlink < 0 || ctl < 0 || watch < 0 ||
        bind(netlink, (struct sockaddr *)&address, sizeof(address)) ||
        inotify_add_watch(watch, "/run", IN_CREATE | IN_MOVED_TO | IN_CLOSE_WRITE) < 0) {
        perror("wan-exec: event setup"); return 111;
    }
    struct pollfd fds[] = {{netlink,POLLIN,0},{watch,POLLIN,0},{signalfd_,POLLIN,0},{timer,POLLIN,0}};
    pid_t child = 0;
    bool quitting = false, stopping = false, retry = false;
    int previous = -1;
    unsigned backoff = 1;
    for (;;) {
        char name[IFNAMSIZ];
        if (fixed) strcpy(name, fixed); else interface_name(name);
        bool online = !quitting && carrier(ctl, name);
        if ((int)online != previous) {
            struct timespec now;
            if (clock_gettime(CLOCK_BOOTTIME,&now)) { stop_group(child,SIGKILL); return 111; }
            fprintf(stderr,"[boot %llu.%03llus] wan-exec: %s carrier %s; %s\n",
                    (unsigned long long)now.tv_sec,(unsigned long long)now.tv_nsec/1000000,
                    name,online?"up":"down",online?"client enabled":"waiting for link event");
            previous = online;
        }
        if (!online && child && !stopping) {
            stopping = true; retry = false;
            stop_group(child, SIGTERM); arm(timer, 3);
        }
        if (!online && !child) {
            retry = false; arm(timer, 0);
            if (quitting) break;
        }
        if (online && !child && !retry) {
            pid_t parent = getpid();
            child = fork();
            if (!child) {
                if (setpgid(0,0) || prctl(PR_SET_PDEATHSIG,SIGTERM) || getppid()!=parent ||
                    sigprocmask(SIG_SETMASK,&original,NULL)) _exit(111);
                execv(argv[arg], argv + arg); perror("wan-exec: exec"); _exit(111);
            }
            if (child < 0) { perror("wan-exec: fork"); return 111; }
            (void)setpgid(child,child);
            stopping = false;
        }
        int ready;
        do { ready = poll(fds,4,-1); } while (ready < 0 && errno == EINTR);
        if (ready < 0) { stop_group(child,SIGKILL); return 111; }
        for (unsigned i=0;i<2;i++) {
            if (fds[i].revents & POLLIN) { char buffer[8192]; while (read(fds[i].fd,buffer,sizeof(buffer))>0) {} }
            if (fds[i].revents & (POLLERR|POLLHUP|POLLNVAL)) { stop_group(child,SIGKILL); return 111; }
        }
        if (fds[2].revents & POLLIN) {
            struct signalfd_siginfo info;
            while (read(signalfd_, &info, sizeof(info)) == sizeof(info)) {
                if (info.ssi_signo == SIGTERM || info.ssi_signo == SIGINT) quitting = true;
                if (info.ssi_signo == SIGHUP) stop_group(child,SIGHUP);
            }
            int status;
            if (child && waitpid(child,&status,WNOHANG) == child) {
                stop_group(child,SIGKILL); child = 0; stopping = false;
                retry = online && !quitting;
                arm(timer,retry?backoff:0);
                if (backoff < 30) backoff = backoff > 15 ? 30 : backoff * 2;
            }
        }
        if (fds[3].revents & POLLIN) {
            unsigned long long expirations;
            (void)read(timer,&expirations,sizeof(expirations));
            if (stopping) stop_group(child,SIGKILL);
            else retry = false;
        }
    }
    return 0;
}
