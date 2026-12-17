/* W^X probe for the Unikraft guest (research, #14). One test per boot. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

static const uint32_t code[] = {0x52800540, 0xd65f03c0}; /* mov w0,#42; ret */
static const volatile int konst = 5;

__attribute__((noinline, aligned(16))) int target(void) { return 7; }

static int run(void *p, const char *what)
{
	memcpy(p, code, sizeof(code));
	__builtin___clear_cache((char *)p, (char *)p + sizeof(code));
	printf("wx: %s: written, calling\n", what);
	fflush(stdout);
	int r = ((int (*)(void))p)();
	printf("wx: %s: EXECUTED, returned %d\n", what, r);
	return r;
}

int main(int argc, char *argv[])
{
	const char *t = argv[argc - 1];
	printf("wx: argc %d, test \"%s\"\n", argc, t);

	if (!strcmp(t, "mmap-rwx")) {
		void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
			       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		printf("wx: mmap(RWX) -> %p\n", m);
		if (m != MAP_FAILED)
			run(m, "mmap RWX");
	} else if (!strcmp(t, "mmap-rw")) {
		void *n = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
			       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		printf("wx: mmap(RW) -> %p\n", n);
		if (n != MAP_FAILED)
			run(n, "mmap RW");
	} else if (!strcmp(t, "mprotect-rx")) {
		/* What a W^X-aware JIT/AOT loader does: write RW, then flip to
		 * RX. */
		void *n = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
			       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		memcpy(n, code, sizeof(code));
		int rc = mprotect(n, 4096, PROT_READ | PROT_EXEC);
		printf("wx: mprotect(RX) -> %d\n", rc);
		__builtin___clear_cache((char *)n, (char *)n + sizeof(code));
		fflush(stdout);
		printf("wx: RX page returned %d\n", ((int (*)(void))n)());
	} else if (!strcmp(t, "malloc")) {
		run(malloc(64), "malloc");
	} else if (!strcmp(t, "text-write")) {
		printf("wx: target() = %d before patch\n", target());
		run((void *)target, ".text patch");
	} else if (!strcmp(t, "rodata-write")) {
		printf("wx: writing const at %p\n", (void *)&konst);
		fflush(stdout);
		*(volatile int *)&konst = 6;
		printf("wx: .rodata WRITTEN, now %d\n", konst);
	}
	puts("wx: done");
	return 0;
}
