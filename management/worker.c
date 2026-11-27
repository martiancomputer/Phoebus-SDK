/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "common.h"
#include <argon2.h>
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

/* These stable Linux UAPI constants are absent from older cross-libc headers.
 * Runtime support is still checked by prctl; unsupported kernels get no PSS
 * exclusion. The syscall is already allowed by the worker sandbox. */
#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#define PR_SET_VMA_ANON_NAME 0
#endif

static void *working;
static size_t working_size;
static int worker_sandbox(void) {
#if defined(__mips__) && __SIZEOF_POINTER__ == 4 &&                            \
    __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define WORK_ARCH AUDIT_ARCH_MIPS
#elif defined(__x86_64__)
#define WORK_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define WORK_ARCH AUDIT_ARCH_AARCH64
#else
#error Unsupported worker audit architecture
#endif
#define ALLOW(name)                                                            \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##name, 0, 1),                       \
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
  struct sock_filter filter[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, WORK_ARCH, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
      ALLOW(close),
      ALLOW(brk),
      ALLOW(munmap),
      ALLOW(mprotect),
      ALLOW(madvise),
      ALLOW(prctl),
      ALLOW(futex),
      ALLOW(rt_sigreturn),
      ALLOW(exit),
      ALLOW(exit_group),
      ALLOW(sendto),
#ifdef SYS_send
      ALLOW(send),
#endif
#ifdef SYS_mmap
      ALLOW(mmap),
#endif
#ifdef SYS_mmap2
      ALLOW(mmap2),
#endif
#ifdef SYS_clock_gettime
      ALLOW(clock_gettime),
#endif
#ifdef SYS_clock_gettime64
      ALLOW(clock_gettime64),
#endif
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)};
  struct sock_fprog p = {.len = sizeof(filter) / sizeof(filter[0]),
                         .filter = filter};
  return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p);
#undef ALLOW
}
static int allocate_work(uint8_t **out, size_t bytes) {
  if (working || !bytes || bytes > (size_t)MGMT_KDF_MAX_KIB * 1024)
    return -1;
  void *p = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED)
    return -1;
  working = p;
  working_size = bytes;
  /* A failed label is NOT treated as a valid PSS exclusion by the sampler. */
#ifdef PR_SET_VMA
  (void)prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long)p, bytes,
              "argon2-work");
#endif
  *out = p;
  return 0;
}
static void release_work(uint8_t *p, size_t bytes) {
  if (p != working || bytes != working_size)
    _exit(2);
  explicit_bzero(p, bytes);
  (void)munmap(p, bytes);
  working = NULL;
  working_size = 0;
}
int main(void) {
#ifdef MGMT_TEST
  (void)prctl(PR_SET_NAME, "MGMT_TEST_WORKER");
#else
  (void)prctl(PR_SET_NAME, "kdf-worker");
#endif
  if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() == 1 ||
      prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_DUMPABLE, 0))
    return 2;
  struct rlimit core = {0, 0}, cpu = {MGMT_KDF_SECONDS, MGMT_KDF_SECONDS},
                memory = {64u * 1024 * 1024, 64u * 1024 * 1024};
  if (setrlimit(RLIMIT_CORE, &core) || setrlimit(RLIMIT_CPU, &cpu))
    return 2;
#ifndef MGMT_TEST
  if (setrlimit(RLIMIT_AS, &memory))
    return 2;
#else
  (void)memory;
#endif
  (void)setpriority(PRIO_PROCESS, 0, 10);
  struct sched_param schedule = {0};
  (void)sched_setscheduler(0, SCHED_BATCH, &schedule);
  for (int fd = 4; fd < 128; fd++)
    close(fd);
  struct worker_input in = {0};
  struct worker_output out = {.magic = 0x4b444631};
  ssize_t n = recv(3, &in, sizeof(in), MSG_TRUNC);
  if (n != sizeof(in) || in.magic != 0x4b444631 || in.version != 1 ||
      in.generate > 1 || !in.length || in.length > MGMT_PASSWORD_MAX)
    return 2;
  if (worker_sandbox())
    return 2;
  argon2_context context = {.out = out.hash,
                            .outlen = 32,
                            .pwd = in.password,
                            .pwdlen = in.length,
                            .salt = in.salt,
                            .saltlen = 16,
                            .t_cost = MGMT_KDF_PASSES,
                            .m_cost = MGMT_KDF_KIB,
                            .lanes = MGMT_KDF_LANES,
                            .threads = MGMT_KDF_LANES,
                            .version = ARGON2_VERSION_13,
                            .allocate_cbk = allocate_work,
                            .free_cbk = release_work,
                            .flags = ARGON2_FLAG_CLEAR_PASSWORD};
  int ret = argon2_ctx(&context, Argon2_id);
  out.ok = ret == ARGON2_OK &&
           (in.generate || secure_equal(out.hash, in.expected, 32));
  explicit_bzero(&in, sizeof(in));
  int result = send(3, &out, sizeof(out), MSG_NOSIGNAL) == sizeof(out) ? 0 : 1;
  explicit_bzero(&out, sizeof(out));
  return ret == ARGON2_OK ? result : 2;
}
