/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Flash probe kernel (#227, ADR 0010): built by unikernel/build.sh as the
 * "flashprobe" variant, in place of the unikernel's main.c, with the
 * product's config. It stands for a guest kernel a module has taken over: it
 * writes to the `virt` machine's first flash device (guest physical 0), which
 * no product code does. The product maps no page there, so the probe maps one
 * first, as a kernel's own code can.
 *
 * The first write of a command turns QEMU's cfi.pflash01 from a ROM the guest
 * reads directly into a device QEMU emulates: under KVM, QEMU removes a memory
 * slot (KVM_SET_USER_MEMORY_REGION), which is outside its allowlist. With the
 * list on, QEMU must die there, after "flash: attempt". Without it (and under
 * emulation, where there is no slot) the probe goes on: it reads the flash's
 * query table back, which shows the write reached the device, puts the device
 * back in read mode, and exits 0.
 *
 * It ignores its command line but for [-t TAG], so `wasmbox run --kernel` can
 * start it as it starts the product.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <uk/bus/platform.h>

#define CFI_QUERY 0x98
#define READ_ARRAY 0xff
#define QRY_AT 0x40 /* the table's entry 0x10: four bytes of flash each */

static char pfx[80] = "wamr";
/* Read at run time: the compiler must not see a constant null pointer. */
static volatile uintptr_t flash_base;

static volatile uint32_t *flash(uintptr_t off)
{
	return (volatile uint32_t *)(flash_base + off);
}

int main(int argc, char *argv[])
{
	char got[4] = "";
	int i, ok;

	if (argc > 2 && !strcmp(argv[1], "-t"))
		snprintf(pfx, sizeof(pfx), "wamr[%s]", argv[2]);

	/* Identity-mapped, as a device: guest physical 0 at address 0. The
	 * call returns the address or an error: 0 is the only good answer here.
	 */
	if (uk_bus_pf_devmap(0, 4096) != 0) {
		printf("flash: no mapping\n");
		printf("\n%s: /flash exited with 2\n", pfx);
		return 2;
	}
	printf("flash: before: %08x\n", (unsigned int)*flash(0));
	printf("flash: attempt\n");
	fflush(stdout);
	*flash(0) = CFI_QUERY;
	for (i = 0; i < 3; i++)
		got[i] = (char)(*flash(QRY_AT + 4 * i) & 0x7f);
	*flash(0) = READ_ARRAY;
	ok = !memcmp(got, "QRY", 3);
	printf("flash: NOT BLOCKED, query table reads %s\n",
	       ok ? "QRY" : "something else");
	printf("flash: after: %08x\n", (unsigned int)*flash(0));
	printf("\n%s: /flash exited with %d\n", pfx, ok ? 0 : 3);
	return ok ? 0 : 3;
}
