/* SPDX-License-Identifier: Apache-2.0 */
/*
 * WAMR's host allocator for Unikraft (#28), in place of WAMR's
 * posix_malloc.c.
 *
 * Unikraft's heap is demand-paged: malloc() hands out addresses, and frames
 * are taken when a page is first touched. A request bigger than the free RAM
 * can therefore succeed and then crash the guest when WAMR fills it. Some
 * WASI calls let a module choose the size (sock_recv allocates the sum of its
 * iovec lengths, fd_write 16 bytes per iovec), so every request is checked
 * against the free RAM first, keeping a margin for small allocations made
 * outside WAMR (libc, Unikraft) and for page tables. A refusal is an ordinary
 * allocation failure, which WAMR reports to the module.
 */
#include <stddef.h> /* before WAMR's headers: musl then defines offsetof first */
#include <stdlib.h>

#include "platform_api_vmcore.h"
#include "uk_mem.h"

#define WASMBOX_MALLOC_MARGIN (4ULL * 1024 * 1024)

static int fits(unsigned size)
{
	unsigned long long free = wasmbox_free_ram();

	return free >= WASMBOX_MALLOC_MARGIN &&
	       size <= free - WASMBOX_MALLOC_MARGIN;
}

void *os_malloc(unsigned size) { return fits(size) ? malloc(size) : NULL; }

/* Conservative: the whole new size must fit, even when the block shrinks. */
void *os_realloc(void *ptr, unsigned size)
{
	return fits(size) ? realloc(ptr, size) : NULL;
}

void os_free(void *ptr) { free(ptr); }

/* No /proc here. */
int os_dumps_proc_mem_info(char *out, unsigned int size)
{
	(void)out;
	(void)size;
	return -1;
}
