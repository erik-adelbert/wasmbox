/* #38: write "started" to stdout and stderr, then spin forever (output before a
 * timeout). */
#include <unistd.h>

int main(void)
{
	volatile unsigned long n = 0;

	if (write(1, "started\n", 8) != 8 || write(2, "spinning\n", 9) != 9)
		return 1;
	for (;;)
		n++;
}
