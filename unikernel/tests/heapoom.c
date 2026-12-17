/*
 * #28: once memory.grow is refused (linear memory has taken the guest's RAM),
 * host-side allocations must still work or fail cleanly, never crash the
 * guest. Three WASI calls make WAMR allocate on its own heap:
 *  - fd_write copies its iovec array, 16 bytes per entry: 128 Ki empty
 *    iovecs ask for 2 MiB, which must succeed;
 *  - 12 Mi empty iovecs ask for 192 MiB. A grow needs old + new size, so
 *    after the refusal about as much RAM as linear memory holds is still
 *    free: 192 MiB is more than that, and must be refused;
 *  - sock_recv allocates the sum of its iovec lengths before it looks at the
 *    socket: 4096 overlapping 64 KiB iovecs ask for 256 MiB, refused too.
 */
#include <stdint.h>
#include <stdio.h>
#include <wasi/api.h>

#define STEP 256 /* pages: 16 MiB */
#define SMALL (128 * 1024)
#define BIG (12 * 1024 * 1024)
#define RECV 4096

/* Not in wasi-libc's headers: WASI preview 1's sock_recv, as WAMR exports it.
 */
__attribute__((import_module("wasi_snapshot_preview1"),
	       import_name("sock_recv"))) uint16_t
sock_recv(uint32_t fd, const __wasi_iovec_t *iov, uint32_t iov_len,
	  uint32_t flags, uint32_t *ro_len, uint32_t *ro_flags);

int main(void)
{
	/* Fresh pages from the first grow on hold the iovecs: zeroed, 64 KiB
	 * aligned. */
	uintptr_t base = __builtin_wasm_memory_size(0) * 65536UL;
	unsigned long n = 0;
	__wasi_size_t written = 0;
	__wasi_ciovec_t *iov = (__wasi_ciovec_t *)base;
	__wasi_iovec_t *riov = (__wasi_iovec_t *)base;
	uint32_t ro_len = 0, ro_flags = 0;
	int step, i;

	for (step = STEP; step > 0; step /= 2)
		while (__builtin_wasm_memory_grow(0, step) != (unsigned long)-1)
			n += step;
	printf("heapoom: grown by %lu pages, refused after\n", n);
	if (n * 65536UL < BIG * sizeof(*iov)) {
		puts("heapoom: not enough memory grown for the test");
		return 1;
	}
	fflush(stdout);

	printf("heapoom: fd_write small: errno %d\n",
	       __wasi_fd_write(1, iov, SMALL, &written));
	fflush(stdout);
	printf("heapoom: fd_write big: errno %d\n",
	       __wasi_fd_write(1, iov, BIG, &written));
	fflush(stdout);
	for (i = 0; i < RECV; i++) {
		riov[i].buf = (uint8_t *)base;
		riov[i].buf_len = 65536;
	}
	printf("heapoom: sock_recv big: errno %d\n",
	       sock_recv(99, riov, RECV, 0, &ro_len, &ro_flags));
	fflush(stdout);
	puts("heapoom: survived");
	return 0;
}
