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
 * WAMR's other allocations come from Unikraft's heap, which is demand-paged
 * over the same free frames: if linear memory took them all, a malloc() that
 * touches a fresh heap page would crash the guest (#28). So a mapping that
 * would leave less than WASMBOX_HEAP_RESERVE of free RAM is refused.
 *
 * The interpreter never runs native code it generated, so no mapping here is
 * ever executable: a request for PROT_EXEC fails. In the aot kernel (#111),
 * os_mprotect() may make a mapping read-execute, never writable and
 * executable at once (W^X, ADR 0003): WAMR's patched AOT loader maps code RW,
 * relocates it, then asks for RX and fails the load if it can't have it.
 *
 * Sealed exec (ADR 0009 decision 8), in the aot kernel: execute is granted
 * once per guest, only while main.c loads the module, and only to a range
 * wholly inside one mapping os_mmap() made during that load. The range is
 * then sealed until the guest exits: os_mprotect() over it, os_munmap() of
 * it (WAMR's unload included; the guest exits next) and os_mmap() with
 * MAP_FIXED over it are refused. Hygiene against WAMR bugs that don't hijack
 * control flow, not a defense against code reuse, which can reach mmap() and
 * mprotect() directly.
 */
#include <stddef.h> /* before WAMR's headers: musl then defines offsetof first */
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sysinfo.h>
#include <unistd.h>

#include "platform_api_vmcore.h"
#include "uk_mem.h"

/*
 * Free RAM kept back for the heap and page tables. WAMR's own heap use is
 * small and mostly made at load time; the largest single host allocation a
 * module can trigger is a WASI iovec copy (16 bytes per entry, the iovecs
 * living in linear memory).
 */
#define WASMBOX_HEAP_RESERVE (16UL * 1024 * 1024)

/* Free RAM, in bytes: frames neither mapped nor holding touched heap pages. */
unsigned long long wasmbox_free_ram(void)
{
	struct sysinfo si;

	if (sysinfo(&si))
		return 0;
	return (unsigned long long)si.freeram * si.mem_unit;
}

/*
 * Would populating len bytes leave the heap its reserve? (The new mapping's
 * page tables, about 0.2% of len, also come out of the reserve.)
 */
static int leaves_reserve(size_t len)
{
	unsigned long long free = wasmbox_free_ram();

	return free >= WASMBOX_HEAP_RESERVE &&
	       len <= free - WASMBOX_HEAP_RESERVE;
}

#ifdef WASMBOX_AOT
#define LOAD_MAPS 64 /* a load needs a handful; more fails the load */

static struct {
	int loading, granted, nmaps;
	uintptr_t maps[LOAD_MAPS][2]; /* [start, end) made during the load */
	uintptr_t seal[2];	      /* [start, end), empty until the grant */
} sx;

void wasmbox_load_begin(void)
{
	sx.loading = 1;
	sx.nmaps = 0;
}

void wasmbox_load_end(void)
{
	sx.loading = 0;
	sx.nmaps = 0;
}

static int overlaps(uintptr_t a, size_t len, const uintptr_t r[2])
{
	return a < r[1] && r[0] < a + len;
}

static int sealed(const void *addr, size_t len)
{
	return overlaps((uintptr_t)addr, len, sx.seal);
}

#ifndef WASMBOX_TEST_DENY_EXEC /* aotdeny grants nothing */
/* A mapping os_mmap() made during the load, holding all of [a, a + len)? */
static int in_load_map(uintptr_t a, size_t len)
{
	int i;

	for (i = 0; i < sx.nmaps; i++)
		if (a >= sx.maps[i][0] && a + len <= sx.maps[i][1])
			return 1;
	return 0;
}
#endif

/* An unmapped range is no longer a load mapping, nor any part of one. */
static void forget(uintptr_t a, size_t len)
{
	int i = 0;

	while (i < sx.nmaps)
		if (overlaps(a, len, sx.maps[i])) {
			sx.nmaps--;
			sx.maps[i][0] = sx.maps[sx.nmaps][0];
			sx.maps[i][1] = sx.maps[sx.nmaps][1];
		} else {
			i++;
		}
}
#else
#define sealed(addr, len) 0
#endif

/* Does [addr, addr + len) wrap past the top of the address space? */
static int wraps(const void *addr, size_t len)
{
	return len > UINTPTR_MAX - (uintptr_t)addr;
}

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
	       ((prot & MMAP_PROT_WRITE) ? PROT_WRITE : 0) |
	       ((prot & MMAP_PROT_EXEC) ? PROT_EXEC : 0);
}

void *os_mmap(void *hint, size_t size, int prot, int flags, os_file_handle file)
{
	int mflags = MAP_ANONYMOUS | MAP_PRIVATE | MAP_POPULATE;
	size_t len = page_round(size);
	void *addr;

	if (!len || (prot & MMAP_PROT_EXEC) || wraps(hint, len) ||
	    file != os_get_invalid_handle() || !leaves_reserve(len))
		return NULL;
	if (flags & MMAP_MAP_FIXED) {
		if (sealed(hint, len))
			return NULL;
		mflags |= MAP_FIXED;
	}
#ifdef WASMBOX_AOT
	if (sx.loading && sx.nmaps == LOAD_MAPS)
		return NULL;
#endif
	addr = mmap(hint, len, map_prot(prot), mflags, -1, 0);
	if (addr == MAP_FAILED)
		return NULL;
#ifdef WASMBOX_AOT
	forget((uintptr_t)addr, len); /* MAP_FIXED may replace one */
	if (sx.loading) {
		sx.maps[sx.nmaps][0] = (uintptr_t)addr;
		sx.maps[sx.nmaps][1] = (uintptr_t)addr + len;
		sx.nmaps++;
	}
#endif
	return addr;
}

void os_munmap(void *addr, size_t size)
{
	size_t len = page_round(size);

	if (!addr || !len || wraps(addr, len) || sealed(addr, len))
		return; /* sealed code stays mapped until the guest exits */
#ifdef WASMBOX_AOT
	forget((uintptr_t)addr, len);
#endif
	if (munmap(addr, len))
		os_printf("os_munmap(%p, %zu) failed\n", addr, len);
}

int os_mprotect(void *addr, size_t size, int prot)
{
	size_t len = page_round(size);

	/*
	 * Nothing to change succeeds, as on Linux, but never as a grant of
	 * execute, which needs a real range. A size that overflows fails.
	 */
	if (!addr || !size)
		return (prot & MMAP_PROT_EXEC) ? -1 : 0;
	if (!len || wraps(addr, len) || sealed(addr, len))
		return -1;
#if defined(WASMBOX_AOT) && !defined(WASMBOX_TEST_DENY_EXEC)
	if (prot & MMAP_PROT_EXEC) {
		uintptr_t a = (uintptr_t)addr;

		if ((prot & MMAP_PROT_WRITE) || !sx.loading || sx.granted ||
		    !in_load_map(a, len))
			return -1;
		/* Sealed before the call: a failed grant is still the one. */
		sx.granted = 1;
		sx.seal[0] = a;
		sx.seal[1] = a + len;
	}
#else /* the interpreter; aotdeny: shows a refusal fails the load */
	if (prot & MMAP_PROT_EXEC)
		return -1;
#endif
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
#ifdef WASMBOX_AOT
	/*
	 * Unikraft, unlike Linux, doesn't sync the caches when it maps a page
	 * executable: the code WAMR just wrote must reach the instruction side.
	 */
	__builtin___clear_cache((char *)start, (char *)start + len);
#else
	(void)start;
	(void)len;
#endif
}
