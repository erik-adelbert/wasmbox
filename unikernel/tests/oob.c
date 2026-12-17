#include <stdio.h>
int main(void)
{
	volatile unsigned char *p =
	    (unsigned char *)0x7ffffff0u; /* far beyond a 64 KiB-page memory */
	puts("oob: writing outside linear memory");
	*p = 1;
	puts("oob: NOT TRAPPED");
	return 0;
}
