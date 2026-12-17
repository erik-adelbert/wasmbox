/* #38: every byte value to stdout (4 times), then 0xff 0x00 to stderr. */
#include <unistd.h>

int main(void)
{
	unsigned char b[1024];
	const unsigned char e[2] = {0xff, 0x00};

	for (int i = 0; i < 1024; i++)
		b[i] = (unsigned char)i;
	if (write(1, b, sizeof(b)) != sizeof(b) || write(2, e, 2) != 2)
		return 1;
	return 0;
}
