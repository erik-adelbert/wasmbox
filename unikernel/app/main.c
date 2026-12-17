/* SPDX-License-Identifier: Apache-2.0 */
/*
 * WasmBox unikernel: load one WASI module from the initrd and run its _start
 * with WAMR's fast interpreter (ADRs 0002, 0003).
 *
 * Usage (after "--" on the kernel command line): [-t TAG] /module.wasm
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

	memset(&init, 0, sizeof(init));
	init.mem_alloc_type = Alloc_With_System_Allocator;
	if (!wasm_runtime_full_init(&init)) {
		fprintf(stderr, "%s: runtime init failed\n", pfx);
		return 1;
	}
	buf = (uint8_t *)bh_read_file_to_buffer(path, &size);
	if (!buf) {
		fprintf(stderr, "%s: cannot read %s\n", pfx, path);
		goto out_runtime;
	}
	module = wasm_runtime_load(buf, size, err, sizeof(err));
	if (!module) {
		fprintf(stderr, "%s: load: %s\n", pfx, err);
		goto out_buf;
	}
	wasm_runtime_set_wasi_args(module, NULL, 0, NULL, 0, NULL, 0, wasi_argv,
				   1);
	inst = wasm_runtime_instantiate(module, WASM_STACK, WASM_HEAP, err,
					sizeof(err));
	if (!inst) {
		fprintf(stderr, "%s: instantiate: %s\n", pfx, err);
		goto out_module;
	}
	if (!wasm_application_execute_main(inst, 0, NULL)) {
		fprintf(stderr, "%s: %s\n", pfx,
			wasm_runtime_get_exception(inst));
		goto out_inst;
	}
	{
		uint32_t code = wasm_runtime_get_wasi_exit_code(inst);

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
	wasm_runtime_free(buf);
out_runtime:
	wasm_runtime_destroy();
	return ret;
}
