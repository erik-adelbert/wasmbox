/* Output without a final newline must not hide the exit status. */
#include <stdio.h>

int main(void)
{
	printf("no newline");
	fflush(stdout);
	return 3;
}
