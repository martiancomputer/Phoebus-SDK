/* SPDX-License-Identifier: GPL-2.0-or-later */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#define CLIENTS 12
struct client {
    char header[4096], reply[192];
    size_t used, sent, length;
    time_t deadline;
};

static int prepare_reply(int fd, struct client *c)
{
    struct sockaddr_in local;
    struct ifreq interface = {.ifr_name = "br0"};
    socklen_t length = sizeof(local);
    char ip[INET_ADDRSTRLEN];
    if (ioctl(fd, SIOCGIFADDR, &interface) ||
        getsockname(fd, (struct sockaddr *)&local, &length) ||
        local.sin_addr.s_addr != ((struct sockaddr_in *)&interface.ifr_addr)->sin_addr.s_addr ||
        !inet_ntop(AF_INET, &local.sin_addr, ip, sizeof(ip))) return -1;
    if (strncmp(c->header, "GET /", 5) && strncmp(c->header, "HEAD /", 6))
        return -1;
    int n = snprintf(c->reply, sizeof(c->reply),
        "HTTP/1.1 302 Found\r\nLocation: https://%s:8443/\r\n"
        "Cache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", ip);
    if (n <= 0 || (size_t)n >= sizeof(c->reply)) return -1;
    c->length = n;
    return 0;
}

static int advance(struct pollfd *p, struct client *c)
{
    ssize_t n;
    if (p->events == POLLIN) {
        n = recv(p->fd, c->header + c->used, sizeof(c->header)-1-c->used, 0);
        if (n > 0) {
            c->used += n;
            c->header[c->used] = 0;
            if (strstr(c->header, "\r\n\r\n")) {
                if (prepare_reply(p->fd, c)) return -1;
                p->events = POLLOUT;
            } else if (c->used == sizeof(c->header)-1) return -1;
            return 0;
        }
    } else {
        n = send(p->fd, c->reply+c->sent, c->length-c->sent, MSG_NOSIGNAL);
        if (n > 0) {
            c->sent += n;
            return c->sent == c->length ? -1 : 0;
        }
    }
    return n < 0 && (errno == EINTR || errno == EAGAIN) ? 0 : -1;
}

int main(void)
{
    static struct client clients[CLIENTS+1];
    struct pollfd fds[CLIENTS+1];
    int listener = socket(AF_INET, SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC, 0);
    struct sockaddr_in addr = {.sin_family=AF_INET, .sin_port=htons(80)};
    int one = 1, active = 0;
    if (listener < 0 || setsockopt(listener,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one)) ||
        setsockopt(listener,SOL_SOCKET,SO_BINDTODEVICE,"br0",4) ||
        bind(listener,(struct sockaddr *)&addr,sizeof(addr)) || listen(listener,16)) return 1;
    for (int i=0;i<=CLIENTS;i++) fds[i]=(struct pollfd){.fd=-1,.events=POLLIN};
    fds[0].fd=listener;
    for (;;) {
        if (poll(fds,CLIENTS+1,active ? 500 : -1)<0) {
            if (errno==EINTR) continue;
            return 1;
        }
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC,&now);
        for (int i=1;i<=CLIENTS;i++) {
            if (fds[i].fd<0) continue;
            if (now.tv_sec>=clients[i].deadline ||
                (fds[i].revents && advance(&fds[i],&clients[i]))) {
                close(fds[i].fd);
                fds[i].fd=-1;
                active--;
            }
        }
        if (!(fds[0].revents & POLLIN)) continue;
        int fd=accept4(listener,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);
        if (fd<0) continue;
        if (active==CLIENTS) { close(fd); continue; }
        int i=1;
        while (fds[i].fd>=0) i++;
        clients[i]=(struct client){.deadline=now.tv_sec+4};
        fds[i]=(struct pollfd){.fd=fd,.events=POLLIN};
        active++;
    }
}
