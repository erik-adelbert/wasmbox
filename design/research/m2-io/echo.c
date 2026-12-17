/* ADR 0004 probe: copy stdin to stdout, report the byte count on stderr. */
#include <stdio.h>
#include <unistd.h>

int main(void)
{
	char buf[4096];
	long total = 0;
	ssize_t n;

	while ((n = read(0, buf, sizeof(buf))) > 0) {
		if (write(1, buf, (size_t)n) != n)
			return 2;
		total += n;
	}
	fprintf(stderr, "echo: %ld bytes, read returned %zd\n", total, n);
	return n < 0 ? 1 : 0;
}
