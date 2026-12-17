/*
 * #41: print, sleep argv[1] seconds (WASI poll_oneoff on a clock), then print
 * how long it slept. The wall-clock deadline must cover sleeping, not just
 * computing.
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	int secs = argc > 1 ? atoi(argv[1]) : 1;
	struct timespec a, b;

	clock_gettime(CLOCK_MONOTONIC, &a);
	printf("io_sleep: %d s\n", secs);
	fflush(stdout);
	sleep((unsigned)secs);
	clock_gettime(CLOCK_MONOTONIC, &b);
	printf("io_sleep: slept %ld ms\n",
	       (long)((b.tv_sec - a.tv_sec) * 1000 +
		      (b.tv_nsec - a.tv_nsec) / 1000000));
	return 0;
}
