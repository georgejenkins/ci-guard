// Asks the kernel for things that a policy can switch off, and for others that
// it can't. Prints what it got.
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static void tell(const char *name, long got) {
  printf("%s: %s\n", name, got < 0 ? strerror(errno) : "ok");
  if (got >= 0) close(got);
}

int main(void) {
  char params[120] = {0};
  tell("io_uring", syscall(425, 1, params));
  tell("vsock", socket(40, SOCK_STREAM, 0));
  tell("crypto", socket(38, SOCK_SEQPACKET, 0));
  tell("rds", socket(21, SOCK_SEQPACKET, 0));
  tell("unix", socket(AF_UNIX, SOCK_STREAM, 0));
  tell("inet", socket(AF_INET, SOCK_STREAM, 0));
  tell("inet6", socket(AF_INET6, SOCK_DGRAM, 0));
  tell("netlink", socket(AF_NETLINK, SOCK_RAW, 0));
  tell("mptcp", socket(AF_INET, SOCK_STREAM, 262));
}
