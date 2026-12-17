/*
 * memory.grow must work (malloc depends on it), and unbounded growth must end
 * with a refused grow, not take the guest down.
 */
#include <stdio.h>

#define STEP 256 /* pages: 16 MiB */

int main(void)
{
	unsigned long n = 0;

	if (__builtin_wasm_memory_grow(0, 1) == (unsigned long)-1) {
		puts("grow: first grow(1) FAILED");
		return 1;
	}
	puts("grow: first grow(1) ok");
	while (__builtin_wasm_memory_grow(0, STEP) != (unsigned long)-1)
		n += STEP;
	printf("grow: refused after %lu more pages (%lu MiB)\n", n, n / 16);
	return 0;
}
