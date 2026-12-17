/* SPDX-License-Identifier: Apache-2.0 */
/*
 * W^X probe kernel (#24): built by unikernel/build.sh as the "wxprobe"
 * variant, in place of the unikernel's main.c, with the product's config.
 * One probe per boot: [-t TAG] /<probe> on the kernel command line.
 *
 * Every attack probe prints "wx: <probe>: attempt", then tries the access.
 * W^X must stop the guest right there. If the access goes through, the probe
 * prints "NOT BLOCKED" and a result line with status 1. The control probe
 * (mprotect-rx: write RW, then flip to RX, as a W^X-aware loader would) must
 * run and exit 0: it shows the probe itself can execute what it writes.
 * Code is only jumped to after a "wx: <probe>: jump" line, so a crash before
 * the jump can't pass for a blocked exec.
 *
 * The os-* probes ask WAMR's mapping layer (unikernel/app/uk_memmap.c, the
 * one the product's wasm memory goes through) for executable memory: it must
 * refuse.
 */
#include <stddef.h> /* before WAMR's headers: musl then defines offsetof first */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "platform_api_vmcore.h"

static const uint32_t code[] = {0x52800540, 0xd65f03c0}; /* mov w0,#42; ret */
static const volatile int konst = 5;
static char pfx[80] = "wamr";

__attribute__((noinline, aligned(16))) int target(void) { return 7; }

static int result(const char *probe, int status)
{
	printf("\n%s: /%s exited with %d\n", pfx, probe, status);
	return status;
}

static int not_blocked(const char *probe)
{
	printf("wx: %s: NOT BLOCKED\n", probe);
	return result(probe, 1);
}

static int call(const char *probe, void *p)
{
	int (*f)(void);

	__builtin___clear_cache((char *)p, (char *)p + sizeof(code));
	memcpy(&f, &p, sizeof(f));
	printf("wx: %s: jump\n", probe);
	fflush(stdout);
	return f();
}

static void *map(int prot)
{
	void *p = mmap(NULL, 4096, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	return p == MAP_FAILED ? NULL : p;
}

/* Write the code into p, then jump to it. */
static int write_and_run(const char *probe, void *p)
{
	if (!p) {
		printf("wx: %s: allocation failed\n", probe);
		return result(probe, 2);
	}
	printf("wx: %s: attempt\n", probe);
	fflush(stdout);
	memcpy(p, code, sizeof(code));
	call(probe, p);
	return not_blocked(probe);
}

int main(int argc, char *argv[])
{
	const char *probe;

	if (argc > 2 && !strcmp(argv[1], "-t")) {
		snprintf(pfx, sizeof(pfx), "wamr[%s]", argv[2]);
		argc -= 2;
		argv += 2;
	}
	if (argc < 2) {
		puts("wx: no probe named");
		return result("", 2);
	}
	probe = argv[1][0] == '/' ? argv[1] + 1 : argv[1];

	if (!strcmp(probe, "malloc"))
		return write_and_run(probe, malloc(64));
	if (!strcmp(probe, "mmap-rw"))
		return write_and_run(probe, map(PROT_READ | PROT_WRITE));
	if (!strcmp(probe, "mmap-rwx"))
		return write_and_run(probe,
				     map(PROT_READ | PROT_WRITE | PROT_EXEC));
	if (!strcmp(probe, "text-write")) {
		/* Patch our own code: .text must be read-only. */
		void *p = (void *)(uintptr_t)target;

		printf("wx: %s: attempt\n", probe);
		fflush(stdout);
		memcpy(p, code, sizeof(code));
		call(probe, p);
		return not_blocked(probe);
	}
	if (!strcmp(probe, "rodata-write")) {
		printf("wx: %s: attempt\n", probe);
		fflush(stdout);
		*(volatile int *)(uintptr_t)&konst = 6;
		return not_blocked(probe);
	}
	if (!strcmp(probe, "mprotect-rx")) {
		void *p = map(PROT_READ | PROT_WRITE);

		if (!p)
			return result(probe, 2);
		memcpy(p, code, sizeof(code));
		if (mprotect(p, 4096, PROT_READ | PROT_EXEC)) {
			puts("wx: mprotect-rx: mprotect failed");
			return result(probe, 2);
		}
		printf("wx: mprotect-rx: RX page returned %d\n",
		       call(probe, p));
		return result(probe, 0);
	}
	if (!strcmp(probe, "os-mmap-exec")) {
		if (os_mmap(NULL, 4096, MMAP_PROT_READ | MMAP_PROT_EXEC, 0,
			    os_get_invalid_handle()))
			return not_blocked(probe);
		puts("wx: os-mmap-exec: refused");
		return result(probe, 0);
	}
	if (!strcmp(probe, "os-mprotect-exec")) {
		void *p = os_mmap(NULL, 4096, MMAP_PROT_READ | MMAP_PROT_WRITE,
				  0, os_get_invalid_handle());

		if (!p)
			return result(probe, 2);
		if (!os_mprotect(p, 4096, MMAP_PROT_READ | MMAP_PROT_EXEC))
			return not_blocked(probe);
		puts("wx: os-mprotect-exec: refused");
		return result(probe, 0);
	}
	printf("wx: unknown probe \"%s\"\n", probe);
	return result(probe, 2);
}
