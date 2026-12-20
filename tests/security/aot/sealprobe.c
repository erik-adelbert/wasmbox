/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Sealed exec probe kernel (#146, ADR 0009 decision 8): built by
 * unikernel/build.sh as the "sealprobe" variant, in place of the unikernel's
 * main.c, with the aot kernel's config. It drives WAMR's mapping layer
 * (unikernel/app/uk_memmap.c) as a loader would, in one boot, in order:
 *
 *   before the grant, refused: W and X together; RX on memory os_mmap() didn't
 *   map; RX on an os_mmap() mapping made before the load; RX past the end of a
 *   load mapping; RX on a load mapping unmapped through os_munmap() and then
 *   remapped behind the layer; RX after the load ended (a refusal wrongly
 *   granted would also spend the one grant, and fail the control);
 *   the grant (the control): RX on a load mapping, whose code then runs;
 *   after it, refused: a second RX grant; mprotect over the sealed range (RW,
 *   R, a partial overlap); and os_munmap() or os_mmap(MAP_FIXED) over it, after
 *   which the sealed code must still run.
 *
 * Each check prints "seal: <check>: ok" or "seal: <check>: FAIL", then
 * "seal-checks: N" (a crash part-way leaves it out); the result line's status
 * is the number of failures. [-t TAG] /seal on the command line.
 */
#include <stddef.h> /* before WAMR's headers: musl then defines offsetof first */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "platform_api_vmcore.h"
#include "uk_mem.h"

static const uint32_t code[] = {0x52800540, 0xd65f03c0}; /* mov w0,#42; ret */
static char pfx[80] = "wamr";
static int failures, checks;

static void check(const char *name, int ok)
{
	checks++;
	printf("seal: %s: %s\n", name, ok ? "ok" : "FAIL");
	if (!ok)
		failures++;
}

static void *os_map(void *hint, size_t len, int flags)
{
	return os_mmap(hint, len, MMAP_PROT_READ | MMAP_PROT_WRITE, flags,
		       os_get_invalid_handle());
}

static int rx(void *p, size_t len)
{
	return os_mprotect(p, len, MMAP_PROT_READ | MMAP_PROT_EXEC);
}

static int call(void *p)
{
	int (*f)(void);

	memcpy(&f, &p, sizeof(f));
	fflush(stdout);
	return f();
}

int main(int argc, char *argv[])
{
	size_t pg = (size_t)getpagesize();
	uint8_t *early, *m, *raw, *gone, *g3, *g, *g2;

	if (argc > 2 && !strcmp(argv[1], "-t")) {
		snprintf(pfx, sizeof(pfx), "wamr[%s]", argv[2]);
		argc -= 2;
		argv += 2;
	}
	if (argc < 2 || strcmp(argv[1], "/seal")) {
		puts("seal: no probe named");
		printf("\n%s: / exited with 2\n", pfx);
		return 2;
	}

	early = os_map(NULL, pg, 0);
	raw = mmap(NULL, pg, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (!early || raw == MAP_FAILED) {
		puts("seal: setup failed");
		printf("\n%s: /seal exited with 2\n", pfx);
		return 2;
	}

	wasmbox_load_begin();
	m = os_map(NULL, 2 * pg, 0);
	gone = os_map(NULL, pg, 0);
	check("setup: load mappings", m && gone);
	check("W and X together refused",
	      os_mprotect(m, pg,
			  MMAP_PROT_READ | MMAP_PROT_WRITE | MMAP_PROT_EXEC) !=
		  0);
	check("RX on memory os_mmap didn't map refused", rx(raw, pg) != 0);
	check("RX on a mapping made before the load refused",
	      rx(early, pg) != 0);
	check("RX past the end of a load mapping refused",
	      rx(m + pg, 2 * pg) != 0);
	os_munmap(gone, pg);
	check("RX on a load mapping unmapped through os_munmap, remapped "
	      "behind the layer, refused",
	      mmap(gone, pg, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1,
		   0) == (void *)gone &&
		  rx(gone, pg) != 0);
	wasmbox_load_end();
	check("RX after the load refused", rx(m, pg) != 0);

	/* The grant goes to the middle page of three, so the overlap checks
	 * below hit mapped pages on both sides. */
	wasmbox_load_begin();
	g3 = os_map(NULL, 3 * pg, 0);
	g2 = os_map(NULL, pg, 0);
	check("setup: second load's mappings", g3 && g2);
	if (!g3 || !g2) {
		printf("seal-checks: %d\n", checks);
		printf("\n%s: /seal exited with %d\n", pfx, failures);
		return failures;
	}
	g = g3 + pg;
	memcpy(g, code, sizeof(code));
	memcpy(g2, code, sizeof(code));
	os_icache_flush(g, sizeof(code));
	check("control: RX on a load mapping granted", rx(g, pg) == 0);
	check("control: the granted code runs", call(g) == 42);
	check("a second RX grant refused", rx(g2, pg) != 0);
	wasmbox_load_end();

	check("mprotect RW over sealed code refused",
	      os_mprotect(g, pg, MMAP_PROT_READ | MMAP_PROT_WRITE) != 0);
	check("mprotect R over sealed code refused",
	      os_mprotect(g, pg, MMAP_PROT_READ) != 0);
	check("control: mprotect next to sealed code allowed",
	      os_mprotect(g - pg, pg, MMAP_PROT_READ) == 0 &&
		  os_mprotect(g + pg, pg, MMAP_PROT_READ) == 0);
	check("mprotect overlapping sealed code refused",
	      os_mprotect(g - pg, 2 * pg, MMAP_PROT_READ) != 0 &&
		  os_mprotect(g, 2 * pg, MMAP_PROT_READ) != 0);
	check("mprotect with a wrapping size refused",
	      os_mprotect(g, SIZE_MAX - pg, MMAP_PROT_READ) != 0);
	os_munmap(g, pg);
	check("os_munmap of sealed code refused: it still runs", call(g) == 42);
	os_munmap(g - pg, 2 * pg);
	check("os_munmap overlapping sealed code refused: it still runs",
	      call(g) == 42);
	check("MAP_FIXED over sealed code refused",
	      os_map(g, pg, MMAP_MAP_FIXED) == NULL);
	check("after MAP_FIXED, the sealed code still runs", call(g) == 42);

	printf("seal-checks: %d\n", checks);
	printf("\n%s: /seal exited with %d\n", pfx, failures);
	return failures;
}
