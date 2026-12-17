/* A store at exactly the end of linear memory must trap. */
#include <stdio.h>

int main(void)
{
	unsigned long end = __builtin_wasm_memory_size(0) * 65536ul;
	volatile unsigned char *p = (volatile unsigned char *)end;

	printf("oob_edge: storing at %#lx (memory end)\n", end);
	fflush(stdout);
	*p = 1;
	puts("oob_edge: NOT TRAPPED");
	return 0;
}
