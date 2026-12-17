/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Run I/O over two virtio-blk disks (ADR 0004, unikernel/io-format.md).
 */
#ifndef WASMBOX_UK_RUNIO_H
#define WASMBOX_UK_RUNIO_H

#include <stddef.h>
#include <stdint.h>

#define RUNIO_KIND_EXIT 1
#define RUNIO_KIND_TRAP 2
#define RUNIO_KIND_REFUSED 3
#define RUNIO_KIND_FUEL 4

struct runio {
	char **argv; /* argv[0] first, NULL-terminated, argc entries */
	uint32_t argc;
	char **envp; /* NAME=value, NULL-terminated, envc entries */
	uint32_t envc;
	uint8_t *module; /* the .wasm, in RAM */
	uint32_t module_size;
	int fd_in, fd_out, fd_err; /* the module's stdin, stdout, stderr */
};

/*
 * Find the run disks and load the run. Returns 1 when there is no block
 * device (the M1 initrd path), 0 on success, and a negative errno when the
 * disks are present but refused: err then says why, and the caller ends the
 * run with runio_status(RUNIO_KIND_REFUSED, 0) if the output disk was found.
 */
int runio_init(struct runio *r, char *err, size_t errlen);

/*
 * Append the final status record (io-format.md) and make it durable. Safe to
 * call once; does nothing when no output disk was found.
 */
void runio_status(int kind, uint32_t code);

#endif /* WASMBOX_UK_RUNIO_H */
