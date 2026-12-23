// SPDX-License-Identifier: MIT
/*
 * wbshim: QEMU's system-call allowlist, installed at the first KVM_RUN (ADR
 * 0010, #212).
 *
 * Preloaded into the host's QEMU by the launcher (wbjail), which also writes
 * the filter: a classic BPF program, in hex, in WASMBOX_QEMU_BPF. This
 * library parses nothing else and decides nothing: it wraps ioctl(), and on the
 * first call whose request is KVM_RUN it installs the program on every thread,
 * then lets the call through. Until then no guest instruction has run, so
 * nothing hostile has had a chance to touch this state.
 *
 * Without a filter it can read, or if the kernel refuses the filter, QEMU
 * exits (125) before the guest runs. If this library isn't loaded at all (the
 * loader only warns), nothing here can say so: the launcher checks QEMU's
 * filter count once the guest runs, and that check is the guard.
 */
#define _GNU_SOURCE
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define KVM_RUN 0xAE80UL
#define MAX_INSNS                                                              \
	1024 /* far above the launcher's program; BPF_MAXINSNS is 4096 */

static struct sock_filter insns[MAX_INSNS];
static struct sock_fprog prog;
static pthread_once_t once = PTHREAD_ONCE_INIT;
static int installed;

static void die(const char *msg)
{
	syscall(SYS_write, 2, msg, strlen(msg));
	_exit(125);
}

static int nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

__attribute__((constructor)) static void wbshim_init(void)
{
	const char *hex = getenv("WASMBOX_QEMU_BPF");
	unsigned char *out = (unsigned char *)insns;
	size_t n, i;

	if (!hex)
		die("wbshim: no filter\n");
	n = strlen(hex);
	if (n == 0 || n % 16 != 0 || n / 16 > MAX_INSNS)
		die("wbshim: bad filter length\n");
	for (i = 0; i < n / 2; i++) {
		int hi = nibble(hex[2 * i]), lo = nibble(hex[2 * i + 1]);

		if (hi < 0 || lo < 0)
			die("wbshim: bad filter\n");
		out[i] = (unsigned char)(hi << 4 | lo);
	}
	prog.len = (unsigned short)(n / 16);
	prog.filter = insns;
	/* QEMU spawns nothing, and nothing else should inherit either. */
	unsetenv("WASMBOX_QEMU_BPF");
	unsetenv("LD_PRELOAD");
}

static void install(void)
{
	/* 0 on success; with TSYNC, the id of a thread that couldn't follow
	 * otherwise. */
	if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
		    SECCOMP_FILTER_FLAG_TSYNC, &prog) != 0)
		die("wbshim: the kernel refused the filter\n");
	installed = 1;
}

int ioctl(int fd, unsigned long request, ...)
{
	va_list ap;
	void *arg;

	va_start(ap, request);
	arg = va_arg(ap, void *);
	va_end(ap);
	if (request == KVM_RUN && !installed)
		pthread_once(&once, install);
	return (int)syscall(SYS_ioctl, fd, request, arg);
}
