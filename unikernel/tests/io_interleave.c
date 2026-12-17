/* #38: out1, err1, out2, err2 as separate writes (unbuffered), exit 7. */
#include <unistd.h>

int main(void)
{
	write(1, "out1\n", 5);
	write(2, "err1\n", 5);
	write(1, "out2\n", 5);
	write(2, "err2\n", 5);
	return 7;
}
