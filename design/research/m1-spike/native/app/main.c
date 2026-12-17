/* SPDX-License-Identifier: Apache-2.0 */
/* WasmBox M1 spike: load a WASI module from the initrd and run its _start. */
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
	const char *path = argc > 1 ? argv[1] : "/hello.wasm";
	char *wasi_argv[] = {(char *)path};
	RuntimeInitArgs init;
	wasm_module_t module = NULL;
	wasm_module_inst_t inst = NULL;
	char err[128];
	uint32_t size = 0;
	uint8_t *buf;
	int ret = 1;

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
				"wamr: native stack bounds unknown or too "
				"small (%p, sp~%p)\n",
				(void *)bound, (void *)&here);
			return 1;
		}
		printf("wamr: native stack %zu KiB below sp\n",
		       (size_t)(&here - bound) / 1024);
	}

	memset(&init, 0, sizeof(init));
	init.mem_alloc_type = Alloc_With_System_Allocator;
	if (!wasm_runtime_full_init(&init)) {
		fprintf(stderr, "wamr: runtime init failed\n");
		return 1;
	}
	buf = (uint8_t *)bh_read_file_to_buffer(path, &size);
	if (!buf) {
		fprintf(stderr, "wamr: cannot read %s\n", path);
		goto out_runtime;
	}
	module = wasm_runtime_load(buf, size, err, sizeof(err));
	if (!module) {
		fprintf(stderr, "wamr: load: %s\n", err);
		goto out_buf;
	}
	wasm_runtime_set_wasi_args(module, NULL, 0, NULL, 0, NULL, 0, wasi_argv,
				   1);
	inst = wasm_runtime_instantiate(module, WASM_STACK, WASM_HEAP, err,
					sizeof(err));
	if (!inst) {
		fprintf(stderr, "wamr: instantiate: %s\n", err);
		goto out_module;
	}
	if (!wasm_application_execute_main(inst, 0, NULL)) {
		fprintf(stderr, "wamr: %s\n", wasm_runtime_get_exception(inst));
		goto out_inst;
	}
	ret = (int)wasm_runtime_get_wasi_exit_code(inst);
	printf("wamr: %s exited with %d\n", path, ret);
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
