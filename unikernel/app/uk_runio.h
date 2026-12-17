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
#define RUNIO_KIND_OUTPUT 5

/* The exception that stops a module at the output cap, as WAMR reports it
 * (wasm_runtime_get_exception adds the "Exception: " prefix). */
#define RUNIO_OUTPUT_LIMIT "output limit exceeded"

struct runio {
	char **argv; /* argv[0] first, NULL-terminated, argc entries */
	uint32_t argc;
	char **envp; /* NAME=value, NULL-terminated, envc entries */
	uint32_t envc;
	uint8_t *module; /* the .wasm, in RAM */
	uint32_t module_size;
	uint8_t *tree; /* the tree region (directory grants), or NULL */
	uint64_t tree_size;
	int fd_in, fd_out, fd_err; /* the module's stdin, stdout, stderr */
	/* A version 2 header carries the run's parameters (ADR 0006); the
	 * kernel command line's values are then ceilings (main.c). */
	int has_params;
	char tag[17];	   /* [0-9a-f]{1,16} */
	uint64_t memory;   /* bytes: 64 KiB..4 GiB, a multiple of 64 KiB */
	uint64_t out_cap;  /* bytes of output (-o) */
	uint64_t tree_cap; /* copy-out budget (-T); 0: none */
	uint32_t fuel;	   /* instructions (-f); 0: no limit */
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

/*
 * From now on, a write past the output cap stops this module instance
 * (a wasm_module_inst_t): its output up to the cap is kept, and the run ends
 * with exception RUNIO_OUTPUT_LIMIT (#41).
 */
void runio_stop_on_overflow(void *inst);

/* Nonzero once a write has crossed the output cap, whoever wrote it (code
 * run at instantiation included): the run's status is then output-limit. */
int runio_output_over(void);

/*
 * The output cap in bytes of log records (headers included), as the host
 * asked for it: the disk's room past it is not used. Default: the disk.
 */
void runio_set_out_cap(uint64_t cap);

/*
 * Append one tree record (io-format.md: a :rw grant's copy-out, ADR 0007
 * section 3) of n bytes, 1 <= n <= 2^30, with the given flags. Not bound by
 * the output cap: anywhere before the status reserve. Returns 0, -ENOSPC when
 * it doesn't fit, or -EIO.
 */
int runio_tree(uint8_t flags, const void *p, size_t n);

#endif /* WASMBOX_UK_RUNIO_H */
