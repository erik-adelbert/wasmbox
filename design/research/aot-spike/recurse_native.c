/*
 * #111: deep recursion that uses only the native stack under AOT (no
 * address-taken locals, so nothing on the module's shadow stack in linear
 * memory). Two recursive calls per frame keep LLVM from turning it into a
 * loop. WAMR's native stack check must stop it.
 */
#include <stdio.h>
volatile int g = 1;
static int depth(int n)
{
	if (g)
		return depth(n + 1) ^ depth(n + 2) ^ n;
	return n;
}
int main(void)
{
	puts("recurse_native: start");
	printf("recurse_native: NOT TRAPPED %d\n", depth(0));
	return 0;
}
