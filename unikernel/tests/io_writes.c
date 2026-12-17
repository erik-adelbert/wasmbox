/* #38: each argument "FD:N" writes N bytes to FD (1 or 2) in one write:
 * 'a'..'z' cycling, continuing across writes so the output is checkable; then
 * exit 0. */
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	static char buf[1 << 20];
	unsigned long k = 0;

	for (int i = 1; i < argc; i++) {
		int fd = argv[i][0] - '0';
		long n = atol(argv[i] + 2);

		if ((fd != 1 && fd != 2) || n < 0 || n > (long)sizeof(buf))
			return 2;
		for (long j = 0; j < n; j++)
			buf[j] = (char)('a' + k++ % 26);
		if (write(fd, buf, (size_t)n) != n)
			return 1;
	}
	return 0;
}
