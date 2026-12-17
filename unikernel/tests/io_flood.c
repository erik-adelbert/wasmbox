/* #38: write N bytes of 'A' to stdout (argv[1]), and as many 'B' to stderr if
 * argv[2] is "both", in 4 KiB writes; then exit 0. */
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int flood(int fd, char c, long n)
{
	static char buf[4096];

	memset(buf, c, sizeof(buf));
	while (n > 0) {
		long k = n < (long)sizeof(buf) ? n : (long)sizeof(buf);

		if (write(fd, buf, (size_t)k) != k)
			return 1;
		n -= k;
	}
	return 0;
}

int main(int argc, char **argv)
{
	long n = argc > 1 ? atol(argv[1]) : 0;

	if (flood(1, 'A', n))
		return 1;
	if (argc > 2 && !strcmp(argv[2], "both") && flood(2, 'B', n))
		return 1;
	return 0;
}
