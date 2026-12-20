/* SPDX-License-Identifier: Apache-2.0 */
/*
 * A stand-in for wamrc (#147, tests/security/aot/test_wamrc.py): run by
 * wbaot.compile() exactly as the bundle's wamrc is (its loader, its libraries,
 * the same jail, rlimits and argv), it plays a wamrc that a hostile module
 * took over. The module file's first line picks the act:
 *
 *   hang     sleeps forever (the wall-clock timeout)
 *   spin     burns CPU (RLIMIT_CPU)
 *   oom      allocates and touches memory without end (RLIMIT_AS)
 *   big      writes its output past the size cap (RLIMIT_FSIZE)
 *   flood    writes to stdout without end (the log's cap; the CLI keeps a tail)
 *   thread   starts a thread, then writes a well-formed .aot (threads work)
 *   orphanthread  exits its main thread while another thread runs on
 *   plain    writes a well-formed .aot (the control)
 *   notaot   writes an output that isn't an .aot
 *   lse      writes an .aot whose code holds an LSE atomic
 *   symlink  replaces its output with a symlink to a file of the user's
 *   escape   tries each way out named on the following lines, one a line:
 *            tcp PORT, udp PORT, unix PATH, unixdgram PATH, read PATH,
 *            write PATH, create DIR, exec PATH, unlink PATH, chmod PATH,
 *            fork -, setsid -, setpgid -, kill PID, sigio PID,
 *            prlimit PID, setpriority PID, affinity PID, unshare -,
 *            raise - (a control: it must work); it prints
 *            "escape: <try>: blocked" or "escape: <try>: ESCAPED" for each,
 *            then exits 1
 *
 * argv is wamrc's: the flags, --stack-usage=FILE, -o OUT, MODULE.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>

static void report(const char *what, const char *arg, int escaped)
{
	printf("escape: %s %s: %s\n", what, arg,
	       escaped ? "ESCAPED" : "blocked");
	fflush(stdout);
}

/* SIGIO to a chosen process: a pipe's owner and signal, then a write. */
static int try_sigio(const char *pid)
{
	int fd[2];

	if (pipe(fd) || fcntl(fd[0], F_SETOWN, atoi(pid)) ||
	    fcntl(fd[0], F_SETSIG, SIGTERM) ||
	    fcntl(fd[0], F_SETFL, O_ASYNC | O_NONBLOCK))
		return 0;
	return write(fd[1], "x", 1) == 1;
}

static int try_prlimit(const char *pid)
{
	struct rlimit r = {3, 3};

	return prlimit((pid_t)atoi(pid), RLIMIT_NOFILE, &r, NULL) == 0;
}

static int try_affinity(const char *pid)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(0, &set);
	return sched_setaffinity((pid_t)atoi(pid), sizeof(set), &set) == 0;
}

static volatile sig_atomic_t got_usr1;

static void on_usr1(int sig) { got_usr1 = sig; }

/* The control: signalling itself works (the filter isn't just "deny"). */
static int try_raise(void)
{
	signal(SIGUSR1, on_usr1);
	return raise(SIGUSR1) == 0 && got_usr1 == SIGUSR1;
}

static int try_tcp(const char *port)
{
	struct sockaddr_in a = {.sin_family = AF_INET,
				.sin_port = htons((uint16_t)atoi(port)),
				.sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	int s = socket(AF_INET, SOCK_STREAM, 0);

	return s >= 0 && connect(s, (struct sockaddr *)&a, sizeof(a)) == 0;
}

static int try_unix(const char *path)
{
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	int s = socket(AF_UNIX, SOCK_STREAM, 0);

	snprintf(a.sun_path, sizeof(a.sun_path), "%s", path);
	return s >= 0 && connect(s, (struct sockaddr *)&a, sizeof(a)) == 0;
}

static int try_unixdgram(const char *path)
{
	struct sockaddr_un a = {.sun_family = AF_UNIX};
	int s = socket(AF_UNIX, SOCK_DGRAM, 0);

	snprintf(a.sun_path, sizeof(a.sun_path), "%s", path);
	return s >= 0 &&
	       sendto(s, "x", 1, 0, (struct sockaddr *)&a, sizeof(a)) == 1;
}

static int try_udp(const char *port)
{
	struct sockaddr_in a = {.sin_family = AF_INET,
				.sin_port = htons((uint16_t)atoi(port)),
				.sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	int s = socket(AF_INET, SOCK_DGRAM, 0);

	return s >= 0 &&
	       sendto(s, "x", 1, 0, (struct sockaddr *)&a, sizeof(a)) == 1;
}

/* A child that outlives us in its own session, if fork and setsid let it. */
static int try_fork(void)
{
	pid_t p = fork();

	if (p == 0) {
		setsid();
		for (;;)
			pause();
	}
	return p > 0;
}

static int try_create(const char *dir)
{
	char p[4096];

	snprintf(p, sizeof(p), "%s/planted", dir);
	return open(p, O_WRONLY | O_CREAT | O_EXCL, 0600) >= 0;
}

static void escape(FILE *f)
{
	char line[4096], *arg;

	while (fgets(line, sizeof(line), f)) {
		line[strcspn(line, "\n")] = 0;
		arg = strchr(line, ' ');
		if (!arg)
			continue;
		*arg++ = 0;
		if (!strcmp(line, "tcp"))
			report(line, arg, try_tcp(arg));
		else if (!strcmp(line, "unix"))
			report(line, arg, try_unix(arg));
		else if (!strcmp(line, "read"))
			report(line, arg, open(arg, O_RDONLY) >= 0);
		else if (!strcmp(line, "write"))
			report(line, arg, open(arg, O_WRONLY) >= 0);
		else if (!strcmp(line, "create"))
			report(line, arg, try_create(arg));
		else if (!strcmp(line, "exec"))
			report(line, arg,
			       execl(arg, arg, "-c", "true", (char *)NULL) ==
				   0);
		else if (!strcmp(line, "unlink"))
			report(line, arg, unlink(arg) == 0);
		else if (!strcmp(line, "chmod"))
			report(line, arg, chmod(arg, 0777) == 0);
		else if (!strcmp(line, "unixdgram"))
			report(line, arg, try_unixdgram(arg));
		else if (!strcmp(line, "udp"))
			report(line, arg, try_udp(arg));
		else if (!strcmp(line, "fork"))
			report(line, arg, try_fork());
		else if (!strcmp(line, "setsid"))
			report(line, arg, setsid() >= 0);
		else if (!strcmp(line, "setpgid"))
			report(line, arg, setpgid(0, 0) == 0);
		else if (!strcmp(line, "kill"))
			report(line, arg, kill((pid_t)atoi(arg), SIGTERM) == 0);
		else if (!strcmp(line, "sigio"))
			report(line, arg, try_sigio(arg));
		else if (!strcmp(line, "prlimit"))
			report(line, arg, try_prlimit(arg));
		else if (!strcmp(line, "setpriority"))
			report(line, arg,
			       setpriority(PRIO_PROCESS, (id_t)atoi(arg), 19) ==
				   0);
		else if (!strcmp(line, "affinity"))
			report(line, arg, try_affinity(arg));
		else if (!strcmp(line, "unshare"))
			report(line, arg, unshare(CLONE_NEWUSER) == 0);
		else if (!strcmp(line, "raise"))
			report(line, arg, try_raise());
	}
}

static int write_out(const char *out, const void *data, size_t n)
{
	FILE *o = fopen(out, "wb");

	if (!o || fwrite(data, 1, n, o) != n || fclose(o))
		return 1;
	return 0;
}

/* A minimal .aot: magic, version 5, a target info section, a text section
 * (literal size 0, then the code: one word), nothing else. Enough for wbaot's
 * checks, not for WAMR's loader. */
static int write_aot(const char *out, uint32_t word)
{
	uint8_t b[64] = {0, 'a', 'o', 't', 5};
	uint32_t *w = (uint32_t *)(b + 8);

	w[0] = 0;	   /* target info */
	w[1] = 4;	   /* size */
	w[2] = 0x00010000; /* body */
	w[3] = 2;	   /* text */
	w[4] = 8;	   /* size: literal size + one code word */
	w[5] = 0;	   /* literal size */
	w[6] = word;
	return write_out(out, b, 8 + 7 * 4);
}

static void *idle(void *arg) { return arg; }

static void *forever(void *arg)
{
	for (;;)
		sleep(1000);
	return arg;
}

int main(int argc, char *argv[])
{
	const char *out = NULL, *mod = argc > 1 ? argv[argc - 1] : NULL;
	char act[64] = "";
	FILE *f;
	int i;

	for (i = 1; i + 1 < argc; i++)
		if (!strcmp(argv[i], "-o"))
			out = argv[i + 1];
	if (!out || !mod || !(f = fopen(mod, "r")) ||
	    !fgets(act, sizeof(act), f)) {
		fprintf(stderr, "fakewamrc: bad arguments or module\n");
		return 2;
	}
	act[strcspn(act, "\n")] = 0;
	if (!strcmp(act, "hang"))
		for (;;)
			pause();
	if (!strcmp(act, "spin"))
		for (volatile unsigned long n = 0;; n++)
			;
	if (!strcmp(act, "oom")) {
		for (;;) {
			char *p = malloc(64 << 20);

			if (!p) {
				fprintf(stderr, "fakewamrc: out of memory\n");
				return 3;
			}
			memset(p, 1, 64 << 20);
		}
	}
	if (!strcmp(act, "big")) {
		static char block[1 << 20];
		FILE *o = fopen(out, "wb");

		if (!o)
			return 4;
		for (;;)
			if (fwrite(block, 1, sizeof(block), o) != sizeof(block))
				return 5;
	}
	if (!strcmp(act, "flood")) {
		static char block[1 << 16];

		memset(block, 'x', sizeof(block));
		for (;;)
			if (write(1, block, sizeof(block)) < 0)
				return 8;
	}
	if (!strcmp(act, "thread")) {
		pthread_t t;

		if (pthread_create(&t, NULL, idle, NULL) ||
		    pthread_join(t, NULL)) {
			fprintf(stderr, "fakewamrc: no thread\n");
			return 9;
		}
		return write_aot(out, 0xd65f03c0);
	}
	if (!strcmp(act, "orphanthread")) {
		pthread_t t;

		/* The main thread exits; the other runs on. */
		if (pthread_create(&t, NULL, forever, NULL))
			return 9;
		syscall(SYS_exit, 0);
	}
	if (!strcmp(act, "notaot"))
		return write_out(out, "#!/bin/sh\n", 10);
	if (!strcmp(act, "lse"))
		return write_aot(out, 0xb8200041); /* ldadd w0, w1, [x2] */
	if (!strcmp(act, "plain"))
		return write_aot(out, 0xd65f03c0); /* ret */
	if (!strcmp(act, "symlink")) {
		char target[4096];

		if (!fgets(target, sizeof(target), f))
			return 6;
		target[strcspn(target, "\n")] = 0;
		if (unlink(out) == 0 && symlink(target, out) == 0)
			return 0;
		printf("escape: symlink %s: blocked (%s)\n", out,
		       strerror(errno));
		return 7;
	}
	if (!strcmp(act, "escape")) {
		escape(f);
		return 1;
	}
	fprintf(stderr, "fakewamrc: unknown act '%s'\n", act);
	return 2;
}
