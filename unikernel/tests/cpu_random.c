/*
 * #40: a host-call loop. Each iteration is a handful of wasm instructions
 * and one random_get of 64 KiB, so nearly all the time is spent in the host
 * (WAMR's WASI layer and the guest kernel): instruction fuel barely moves,
 * and only a CPU-time limit (or the wall clock) stops it.
 */
#include <stdio.h>
#include <wasi/api.h>

int main(void)
{
	static uint8_t buf[65536];
	unsigned long n = 0;

	puts("cpu_random: start");
	fflush(stdout);
	for (;;) {
		if (__wasi_random_get(buf, sizeof(buf)) != 0)
			return 1;
		n++;
	}
}
