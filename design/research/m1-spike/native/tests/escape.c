#include <errno.h>
#include <stdio.h>
#include <string.h>
int main(void)
{
	const char *paths[] = {"/hello.wasm", "/", "/dev/null",
			       "../hello.wasm"};
	for (unsigned i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
		FILE *f = fopen(paths[i], "r");
		printf("escape: open %s: %s\n", paths[i],
		       f ? "OPENED" : strerror(errno));
		if (f)
			fclose(f);
	}
	return 0;
}
