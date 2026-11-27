/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Run as root in an isolated test root to exercise real, different UIDs. */
#include "../common.h"
#include <assert.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
  if (geteuid() != 0) {
    puts("SKIP identity isolation requires root");
    return 77;
  }
  char root[] = "/tmp/management-identity-XXXXXX";
  assert(mkdtemp(root));
  strcpy(mgmt_prefix, root);
  char path[768];
  const char *dirs[] = {"/run", RUNTIME, RUNTIME "/authd"};
  for (unsigned i = 0; i < 3; i++) {
    path_name(path, sizeof(path), dirs[i]);
    assert(!mkdir(path, 0755));
  }
  path_name(path, sizeof(path), RUNTIME "/authd");
  assert(!chown(path, 2101, 2100) && !chmod(path, 0750));
  assert(!chmod(root, 0755));
  int ready[2];
  assert(!pipe(ready));
  pid_t parent = getpid(), child = fork();
  assert(child >= 0);
  if (!child) {
    close(ready[0]);
    assert(!setgroups(0, NULL) && !setgid(2100) && !setuid(2101));
    int listener = ipc_listen(AUTH);
    assert(listener >= 0);
    assert(write(ready[1], "1", 1) == 1);
    close(ready[1]);
    struct pollfd event = {.fd = listener, .events = POLLIN};
    assert(poll(&event, 1, 3000) > 0);
    struct ipc_client peer;
    assert(peer_accept(listener, &peer, 3) >= 0);
    assert(peer.role == SUPERVISOR && peer.pid == parent && peer.uid == 0);
    event.fd = peer.fd;
    assert(poll(&event, 1, 3000) > 0);
    char request[1024];
    assert(ipc_recv(peer.fd, request, sizeof(request)) > 0);
    assert(!reply_send(peer.fd, "local", 200, NULL, "{\"verified\":true}"));
    close(peer.fd);
    close(listener);
    _exit(0);
  }
  close(ready[1]);
  path_name(path, sizeof(path), RUNTIME "/roles");
  int roles = open(path, O_CREAT | O_WRONLY, 0644);
  assert(roles >= 0);
  char text[80];
  int length =
      snprintf(text, sizeof(text), "0 %ld\n2 %ld\n", (long)parent, (long)child);
  assert(!full_write(roles, text, (size_t)length));
  close(roles);
  char byte;
  assert(read(ready[0], &byte, 1) == 1);
  close(ready[0]);
  char control[768];
  snprintf(control, sizeof(control), "%s/control", root);
  int control_fd = open(control, O_CREAT | O_WRONLY, 0444);
  assert(control_fd >= 0);
  close(control_fd);
  assert(!drop_identity(SUPERVISOR));
  assert(open(control, O_WRONLY) < 0);
  assert(!chmod(control, 0644));
  control_fd = open(control, O_WRONLY);
  assert(control_fd >= 0);
  close(control_fd);
  assert(!unlink(control));
  assert(getgid() == 2100 && getgroups(0, NULL) == 0);
  char reply[1024];
  assert(ipc_rpc(AUTH, "identity.check", "{}", reply, sizeof(reply), 2000) > 0);
  assert(strstr(reply, "\"verified\":true"));
  int status;
  assert(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
         !WEXITSTATUS(status));
  path_name(path, sizeof(path), RUNTIME "/authd");
  assert(!chown(path, 0, 0));
  path_name(path, sizeof(path), RUNTIME "/authd/control.sock");
  assert(!unlink(path));
  path_name(path, sizeof(path), RUNTIME "/authd/lock");
  assert(!unlink(path));
  path_name(path, sizeof(path), RUNTIME "/authd");
  assert(!rmdir(path));
  path_name(path, sizeof(path), RUNTIME "/roles");
  assert(!unlink(path));
  path_name(path, sizeof(path), RUNTIME);
  assert(!rmdir(path));
  path_name(path, sizeof(path), "/run");
  assert(!rmdir(path));
  assert(!rmdir(root));
  puts("PASS real-UID supervisor/auth socket access with DAC override dropped");
}
