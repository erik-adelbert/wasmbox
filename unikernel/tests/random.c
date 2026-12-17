/* WASI random_get must work: wasi-libc's getentropy and arc4random depend on
 * it. */
#include <stdio.h>
#include <unistd.h>

int main(void)
{
	unsigned char a[32] = {0}, b[32] = {0};
	int same = 1;

	if (getentropy(a, sizeof(a)) || getentropy(b, sizeof(b))) {
		puts("random: getentropy FAILED");
		return 1;
	}
	for (unsigned i = 0; i < sizeof(a); i++)
		same &= a[i] == b[i];
	puts(same ? "random: two draws are identical: FAILED" : "random: ok");
	return same;
}
