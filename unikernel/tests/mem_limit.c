/*
 * #39: run with --memory L and argv[1] = L in bytes (0: the module's own
 * maximum applies, print only). Linear memory must grow to exactly L, one
 * page at the end included, and refuse one page more. Then, at the limit,
 * WASI calls make WAMR allocate on the guest's heap, more than the guest's
 * RAM can hold: each must fail cleanly (an errno), never crash the guest.
 *  - fd_write copies its iovec array: one empty iovec per 8 bytes of the
 *    pages grown (fresh, so zeroed) asks for about 2 x L on the host;
 *  - sock_recv allocates the sum of its iovec lengths first: 4096
 *    overlapping iovecs as long as linear memory ask for 4096 x L (capped
 *    by WAMR's u32 arithmetic, refused either way).
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <wasi/api.h>

#define PAGE 65536UL
#define RECV 4096

__attribute__((import_module("wasi_snapshot_preview1"),
	       import_name("sock_recv"))) uint16_t
sock_recv(uint32_t fd, const __wasi_iovec_t *iov, uint32_t iov_len,
	  uint32_t flags, uint32_t *ro_len, uint32_t *ro_flags);

int main(int argc, char **argv)
{
	unsigned long limit = argc > 1 ? strtoul(argv[1], NULL, 10) : 0;
	unsigned long pages, first = __builtin_wasm_memory_size(0);
	__wasi_size_t written = 0;
	uint32_t ro_len = 0, ro_flags = 0;
	__wasi_ciovec_t *iov = (__wasi_ciovec_t *)(first * PAGE);
	static __wasi_iovec_t riov[RECV];
	unsigned long n;
	int step;

	for (step = 1024; step > 0; step /= 2)
		while (__builtin_wasm_memory_grow(0, step) != (unsigned long)-1)
			;
	pages = __builtin_wasm_memory_size(0);
	printf("mem_limit: %lu pages (%lu KiB)\n", pages, pages * 64);
	if (!limit)
		return 0;
	if (pages * PAGE != limit) {
		printf("mem_limit: FAIL: expected %lu bytes\n", limit);
		return 1;
	}
	if (__builtin_wasm_memory_grow(0, 1) != (unsigned long)-1) {
		puts("mem_limit: FAIL: grew past the limit");
		return 1;
	}
	fflush(stdout);
	if (pages == first) { /* nothing grown: no room for the iovecs */
		puts("mem_limit: survived");
		return 0;
	}

	n = (pages - first) * PAGE / sizeof(*iov);
	printf("mem_limit: fd_write %lu iovecs: errno %d\n", n,
	       __wasi_fd_write(1, iov, (__wasi_size_t)n, &written));
	fflush(stdout);
	for (int i = 0; i < RECV; i++) {
		riov[i].buf = (uint8_t *)(first * PAGE);
		riov[i].buf_len = (pages - first) * PAGE;
	}
	printf("mem_limit: sock_recv: errno %d\n",
	       sock_recv(99, riov, RECV, 0, &ro_len, &ro_flags));
	puts("mem_limit: survived");
	return 0;
}
