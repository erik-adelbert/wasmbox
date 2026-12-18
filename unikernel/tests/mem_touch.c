/*
 * #45: memory a runtime needs for N MiB of guest memory in use. argv[1] = N,
 * 1..4095 (default 16): grows linear memory by N MiB, writes every 4 KiB page,
 * reads them back and prints a checksum (N x 32640), so every page is touched
 * and the work can't be optimised away.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#define PAGE 65536UL
#define MAX_MIB 4095UL /* wasm32: N << 20 must fit in 32 bits */

int main(int argc, char **argv)
{
	unsigned long mib = 16, len, base, i, sum = 0;
	volatile unsigned char *p;
	char *end;

	if (argc > 1) {
		errno = 0;
		mib = strtoul(argv[1], &end, 10);
		if (errno || end == argv[1] || *end || argv[1][0] == '-' ||
		    !mib || mib > MAX_MIB) {
			printf("mem_touch: N must be 1..%lu MiB\n", MAX_MIB);
			return 2;
		}
	}
	len = mib << 20;
	base = __builtin_wasm_memory_grow(0, len / PAGE);
	if (base == (unsigned long)-1) {
		printf("mem_touch: grow by %lu MiB FAILED\n", mib);
		return 1;
	}
	p = (volatile unsigned char *)(base * PAGE);
	for (i = 0; i < len; i += 4096)
		p[i] = (unsigned char)(i >> 12);
	for (i = 0; i < len; i += 4096)
		sum += p[i];
	printf("mem_touch: %lu MiB touched, checksum %lu\n", mib, sum);
	return 0;
}
