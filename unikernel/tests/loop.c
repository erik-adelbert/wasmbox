/*
 * Never returns: nothing in the guest bounds CPU time (ADR 0003), so the host
 * must. run.sh's timeout has to stop it.
 */
#include <stdio.h>

int main(void)
{
	puts("loop: start");
	fflush(stdout);
	for (volatile unsigned i = 0;; i++)
		;
}
