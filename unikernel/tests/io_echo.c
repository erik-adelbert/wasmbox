/* #38: copy stdin to stdout, then report the byte count on stderr. */
#include <stdio.h>
#include <unistd.h>

int main(void)
{
	static char buf[65536];
	long total = 0;
	ssize_t n;

	while ((n = read(0, buf, sizeof(buf))) > 0) {
		for (ssize_t off = 0; off < n;) {
			ssize_t w = write(1, buf + off, (size_t)(n - off));

			if (w <= 0)
				return 2;
			off += w;
		}
		total += n;
	}
	fprintf(stderr, "echo: %ld bytes\n", total);
	return n < 0 ? 1 : 0;
}
