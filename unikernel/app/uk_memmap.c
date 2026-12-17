/* SPDX-License-Identifier: Apache-2.0 */
/*
 * WAMR's memory-mapping layer for Unikraft (#24), in place of WAMR's
 * posix_memmap.c and common/memory/mremap.c.
 *
 * With paging (LIBUKVMEM), an anonymous mmap() only reserves addresses: pages
 * are allocated on first touch. When RAM runs out, that touch is a page fault
 * nothing can satisfy, and the guest crashes (memory.grow did, inside
 * os_mremap_slow's memcpy). Here every mapping is populated up front
 * (MAP_POPULATE): Unikraft then fails mmap() cleanly when RAM is short, and
 * WAMR reports a refused memory.grow instead.
 *
 * This covers wasm linear memory only. WAMR's other allocations come from
 * Unikraft's heap, which is still demand-paged: if linear memory has taken
 * the free frames, a malloc() that touches a fresh heap page still crashes
 * the guest (issue #28).
 *
 * The interpreter never runs native code it generated, so no mapping here is
 * ever executable: a request for PROT_EXEC fails.
 */
#include <stddef.h> /* before WAMR's headers: musl then defines offsetof first */
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "platform_api_vmcore.h"

static size_t page_round(size_t size)
{
	size_t page = (size_t)getpagesize();

	if (size > SIZE_MAX - (page - 1))
		return 0;
	return (size + page - 1) & ~(page - 1);
}

static int map_prot(int prot)
{
	return ((prot & MMAP_PROT_READ) ? PROT_READ : 0) |
	       ((prot & MMAP_PROT_WRITE) ? PROT_WRITE : 0);
}

void *os_mmap(void *hint, size_t size, int prot, int flags, os_file_handle file)
{
	int mflags = MAP_ANONYMOUS | MAP_PRIVATE | MAP_POPULATE;
	size_t len = page_round(size);
	void *addr;

	if (!len || (prot & MMAP_PROT_EXEC) || file != os_get_invalid_handle())
		return NULL;
	if (flags & MMAP_MAP_FIXED)
		mflags |= MAP_FIXED;
	addr = mmap(hint, len, map_prot(prot), mflags, -1, 0);
	return addr == MAP_FAILED ? NULL : addr;
}

void os_munmap(void *addr, size_t size)
{
	size_t len = page_round(size);

	if (addr && len && munmap(addr, len))
		os_printf("os_munmap(%p, %zu) failed\n", addr, len);
}

int os_mprotect(void *addr, size_t size, int prot)
{
	size_t len = page_round(size);

	if (!addr)
		return 0;
	if (!len || (prot & MMAP_PROT_EXEC))
		return -1;
	return mprotect(addr, len, map_prot(prot));
}

/*
 * Unikraft's mremap() is a stub (spike finding N7): copy into a new, populated
 * mapping. If that mapping can't be had, the old one is left untouched.
 */
void *os_mremap(void *old_addr, size_t old_size, size_t new_size)
{
	void *new_addr =
	    os_mmap(NULL, new_size, MMAP_PROT_READ | MMAP_PROT_WRITE, 0,
		    os_get_invalid_handle());

	if (!new_addr)
		return NULL;
	memcpy(new_addr, old_addr, new_size < old_size ? new_size : old_size);
	os_munmap(old_addr, old_size);
	return new_addr;
}

void os_dcache_flush(void) {}

void os_icache_flush(void *start, size_t len)
{
	(void)start;
	(void)len;
}
