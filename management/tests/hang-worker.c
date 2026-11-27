/* Test fixture only; never installed in firmware. */
#include <sys/socket.h>
#include <sys/prctl.h>
#include <unistd.h>
int main(void) {
  prctl(PR_SET_NAME,"hang-worker");
  char packet[1024];
  if (recv(3, packet, sizeof(packet), 0) <= 0) return 1;
  for (;;) pause();
}
