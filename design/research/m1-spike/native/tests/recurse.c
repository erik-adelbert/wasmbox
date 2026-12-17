#include <stdio.h>
static int depth(volatile int n)
{
	volatile char pad[256];
	pad[0] = (char)n;
	return depth(n + 1) + pad[0];
}
int main(void)
{
	puts("recurse: start");
	printf("recurse: NOT TRAPPED %d\n", depth(0));
	return 0;
}
