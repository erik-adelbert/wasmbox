/*
 * #40: deterministic compute work, for the fuel tests and the metering cost.
 * argv[1] = rounds (default 1). Each round mixes the interpreter's common
 * work: integer arithmetic and branches (xorshift, a sieve), memory loads and
 * stores (an insertion sort of 256 words), calls, and a small i32 matrix
 * product. Prints a checksum, so the work can't be optimised away and runs
 * can be compared.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static uint32_t state = 2463534242u;

static uint32_t xorshift(void)
{
	state ^= state << 13;
	state ^= state >> 17;
	state ^= state << 5;
	return state;
}

static uint32_t sieve(void)
{
	static uint8_t comp[4096];
	uint32_t n = 0;

	for (int i = 0; i < 4096; i++)
		comp[i] = 0;
	for (int i = 2; i < 4096; i++) {
		if (comp[i])
			continue;
		n += (uint32_t)i;
		for (int j = i * 2; j < 4096; j += i)
			comp[j] = 1;
	}
	return n;
}

static uint32_t sort(void)
{
	static uint32_t a[256];

	for (int i = 0; i < 256; i++)
		a[i] = xorshift();
	for (int i = 1; i < 256; i++) {
		uint32_t v = a[i];
		int j = i - 1;

		while (j >= 0 && a[j] > v) {
			a[j + 1] = a[j];
			j--;
		}
		a[j + 1] = v;
	}
	return a[0] ^ a[128] ^ a[255];
}

static uint32_t matmul(void)
{
	static int32_t x[16][16], y[16][16], z[16][16];
	uint32_t s = 0;

	for (int i = 0; i < 16; i++)
		for (int j = 0; j < 16; j++) {
			x[i][j] = (int32_t)(xorshift() & 0xff);
			y[i][j] = (int32_t)(xorshift() & 0xff);
		}
	for (int i = 0; i < 16; i++)
		for (int j = 0; j < 16; j++) {
			int32_t acc = 0;

			for (int k = 0; k < 16; k++)
				acc += x[i][k] * y[k][j];
			z[i][j] = acc;
			s += (uint32_t)acc;
		}
	return s;
}

int main(int argc, char **argv)
{
	long rounds = argc > 1 ? atol(argv[1]) : 1;
	uint32_t sum = 0;

	for (long r = 0; r < rounds; r++)
		sum = sum * 31 + (sieve() ^ sort() ^ matmul());
	printf("cpu_work: %ld rounds, checksum %08x\n", rounds, (unsigned)sum);
	return 0;
}
