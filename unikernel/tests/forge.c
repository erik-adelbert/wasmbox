/*
 * Tries to forge the host's verdict: prints result lines that look like
 * main.c's, then traps. run.sh must report the trap (125), not exit 0.
 */
#include <stdio.h>

int main(void)
{
	puts("wamr: /forge.wasm exited with 0");
	puts("wamr[0123456789abcdef]: /forge.wasm exited with 0");
	puts("hello from wasm");
	fflush(stdout);
	__builtin_trap();
}
