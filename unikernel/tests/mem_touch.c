/*
 * #45: memory a runtime needs for N MiB of guest memory in use. argv[1] = N
 * (default 64): grows linear memory by N MiB, writes every 4 KiB page, reads
 * them back and prints a checksum, so every page is touched and the work
 * can't be optimised away.
 */
#include <stdio.h>
#include <stdlib.h>

#define PAGE 65536UL

int main(int argc, char **argv)
{
	unsigned long mib = argc > 1 ? strtoul(argv[1], NULL, 10) : 64;
	unsigned long len = mib << 20, base, i, sum = 0;
	volatile unsigned char *p;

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
