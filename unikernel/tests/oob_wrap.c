/*
 * address + static offset past 2^32 must trap, not wrap to a low address.
 * The base is hidden from the compiler: otherwise clang folds 0xfffffff0 + 0x20
 * to the constant 0x10 (32-bit wrap in C) and the store becomes a valid one.
 * Check with llvm-objdump: the store must read "i32.store8 32" on a dynamic
 * base.
 */
#include <stdint.h>
#include <stdio.h>

struct big {
	char pad[0x20];
	char x;
};

int main(void)
{
	uintptr_t base = 0xfffffff0u;
	volatile struct big *b;

	__asm__ volatile("" : "+r"(base));
	b = (volatile struct big *)base;
	puts("oob_wrap: storing at 0xfffffff0 + offset 0x20");
	fflush(stdout);
	b->x = 1;
	puts("oob_wrap: NOT TRAPPED");
	return 0;
}
