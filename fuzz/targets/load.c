/* SPDX-License-Identifier: Apache-2.0 */
/*
 * libFuzzer target: WAMR's loader on hostile bytes (M3, #182).
 *
 * WAMR at its pinned commit with WasmBox's patches
 * (unikernel/patches/wamr-*.patch), built with the product's configuration plus
 * AOT (unikernel/pins.sh, WAMR_CMAKE_FLAGS_AOT), for Linux, under
 * AddressSanitizer and UBSan. Each input is loaded, then instantiated with WASI
 * as the guest does (unikernel/app/main.c: wasm_runtime_set_wasi_args), then
 * torn down. Nothing runs: the loader and instantiation are what parse the
 * module's bytes.
 *
 * Built twice: fuzz-wasm keeps only inputs that start with the wasm magic,
 * fuzz-aot (-DAOT) only those with the AOT magic, so each campaign spends its
 * time on one loader.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "wasm_export.h"

#ifdef AOT
static const uint8_t magic[4] = {0x00, 'a', 'o', 't'};
#else
static const uint8_t magic[4] = {0x00, 'a', 's', 'm'};
#endif

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	RuntimeInitArgs init;

	(void)argc;
	(void)argv;
	memset(&init, 0, sizeof(init));
	init.mem_alloc_type = Alloc_With_System_Allocator;
	if (!wasm_runtime_full_init(&init))
		abort();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char error[128];
	wasm_module_t module;
	wasm_module_inst_t inst;
	uint8_t *buf;

	if (size < sizeof(magic) || memcmp(data, magic, sizeof(magic)) != 0 ||
	    size > UINT32_MAX)
		return -1; /* not this loader's input: keep it out of the corpus
			    */
	/* The loader may write to its buffer (AOT relocations): a copy, as the
	 * guest's own. */
	buf = malloc(size);
	if (!buf)
		return 0;
	memcpy(buf, data, size);
	module = wasm_runtime_load(buf, (uint32_t)size, error, sizeof(error));
	if (module) {
		wasm_runtime_set_wasi_args(module, NULL, 0, NULL, 0, NULL, 0,
					   NULL, 0);
		inst = wasm_runtime_instantiate(module, 64 * 1024, 64 * 1024,
						error, sizeof(error));
		if (inst)
			wasm_runtime_deinstantiate(inst);
		wasm_runtime_unload(module);
	}
	free(buf);
	return 0;
}
