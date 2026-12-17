/* SPDX-License-Identifier: Apache-2.0 */
/*
 * WasmBox unikernel: run one WASI module's _start with WAMR's fast interpreter
 * (ADRs 0002, 0003).
 *
 * With two block devices, the run comes from the run I/O disks (ADR 0004,
 * unikernel/io-format.md): module, argv, env and stdin from the input disk,
 * stdout, stderr and a final status record to the output disk. Without block
 * devices (M1 path), the module is a file in the initrd.
 *
 * Usage (after "--" on the kernel command line): [-t TAG] [/module.wasm]
 * With a tag, every line this program prints starts with "wamr[TAG]:". The
 * host picks a fresh random tag per run; the module never sees it (its argv
 * is only its own path), so it cannot forge the result line.
 */
#include <stddef.h> /* before WAMR's headers: musl then defines offsetof first */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <uk/plat/config.h>

#include "bh_read_file.h"
#include "platform_api_vmcore.h"
#include "wasm_export.h"

#include "uk_runio.h"

#define WASM_STACK (64 * 1024)
#ifdef WASMBOX_TEST_TIGHT_STACK_BOUND
#define MIN_NATIVE_STACK (1 * 1024) /* test build: see uk_platform.c */
#else
#define MIN_NATIVE_STACK (256 * 1024)
#endif
#define WASM_HEAP 0

int main(int argc, char *argv[])
{
	const char *tag = NULL;
	const char *path = "/hello.wasm";
	char pfx[80] = "wamr";
	char *wasi_argv[1];
	char **run_argv = wasi_argv;
	int run_argc = 1;
	struct runio rio;
	char rerr[128];
	int disks;
	RuntimeInitArgs init;
	wasm_module_t module = NULL;
	wasm_module_inst_t inst = NULL;
	char err[128];
	uint32_t size = 0;
	uint8_t *buf;
	int ret = 1;

	if (argc > 2 && !strcmp(argv[1], "-t")) {
		tag = argv[2];
		argc -= 2;
		argv += 2;
	}
	if (argc > 1)
		path = argv[1];
	if (tag)
		snprintf(pfx, sizeof(pfx), "wamr[%s]", tag);
	wasi_argv[0] = (char *)path;

	/*
	 * WAMR silently skips its native stack overflow check when the platform
	 * cannot tell the stack bounds (uk_platform.c). Refuse to run without
	 * it.
	 */
	{
		uint8_t here;
		uint8_t *bound = os_thread_get_stack_boundary();

		if (!bound || &here <= bound ||
		    (size_t)(&here - bound) < MIN_NATIVE_STACK ||
		    (size_t)(&here - bound) > STACK_SIZE) {
			fprintf(stderr,
				"%s: native stack bounds unknown or too "
				"small (%p, sp~%p)\n",
				pfx, (void *)bound, (void *)&here);
			return 1;
		}
		printf("%s: native stack %zu KiB below sp\n", pfx,
		       (size_t)(&here - bound) / 1024);
	}

	disks = runio_init(&rio, rerr, sizeof(rerr));
	if (disks < 0) {
		fprintf(stderr, "%s: run disks refused: %s\n", pfx, rerr);
		runio_status(RUNIO_KIND_REFUSED, 0);
		return 1;
	}
	if (disks == 0) {
		path = rio.argv[0];
		run_argv = rio.argv;
		run_argc = (int)rio.argc;
	}

	memset(&init, 0, sizeof(init));
	init.mem_alloc_type = Alloc_With_System_Allocator;
	if (!wasm_runtime_full_init(&init)) {
		fprintf(stderr, "%s: runtime init failed\n", pfx);
		runio_status(RUNIO_KIND_REFUSED, 0);
		return 1;
	}
	if (disks == 0) {
		buf = rio.module;
		size = rio.module_size;
	} else {
		buf = (uint8_t *)bh_read_file_to_buffer(path, &size);
	}
	if (!buf) {
		fprintf(stderr, "%s: cannot read %s\n", pfx, path);
		goto out_runtime;
	}
	module = wasm_runtime_load(buf, size, err, sizeof(err));
	if (!module) {
		fprintf(stderr, "%s: load: %s\n", pfx, err);
		runio_status(RUNIO_KIND_REFUSED, 0);
		goto out_buf;
	}
	if (disks == 0)
		wasm_runtime_set_wasi_args_ex(
		    module, NULL, 0, NULL, 0, (const char **)rio.envp, rio.envc,
		    run_argv, run_argc, rio.fd_in, rio.fd_out, rio.fd_err);
	else
		wasm_runtime_set_wasi_args(module, NULL, 0, NULL, 0, NULL, 0,
					   run_argv, run_argc);
	inst = wasm_runtime_instantiate(module, WASM_STACK, WASM_HEAP, err,
					sizeof(err));
	if (!inst) {
		fprintf(stderr, "%s: instantiate: %s\n", pfx, err);
		runio_status(RUNIO_KIND_REFUSED, 0);
		goto out_module;
	}
	if (!wasm_runtime_lookup_function(inst, "_start")) {
		fprintf(stderr, "%s: the module has no _start\n", pfx);
		runio_status(RUNIO_KIND_REFUSED, 0);
		goto out_inst;
	}
	if (!wasm_application_execute_main(inst, 0, NULL)) {
		fprintf(stderr, "%s: %s\n", pfx,
			wasm_runtime_get_exception(inst));
		runio_status(RUNIO_KIND_TRAP, 0);
		goto out_inst;
	}
	{
		uint32_t code = wasm_runtime_get_wasi_exit_code(inst);

		runio_status(RUNIO_KIND_EXIT, code);

		/*
		 * The module's output may not end with a newline: start ours
		 * on a fresh line so the host finds it.
		 */
		printf("\n%s: %s exited with %u\n", pfx, path, (unsigned)code);
		ret = code > 255 ? 255 : (int)code;
	}
out_inst:
	wasm_runtime_deinstantiate(inst);
out_module:
	wasm_runtime_unload(module);
out_buf:
	if (disks == 0)
		free(buf);
	else
		wasm_runtime_free(buf);
out_runtime:
	wasm_runtime_destroy();
	return ret;
}
