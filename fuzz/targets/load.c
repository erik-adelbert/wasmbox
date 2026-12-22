/* SPDX-License-Identifier: Apache-2.0 */
/*
 * libFuzzer target: WAMR's loader on hostile bytes (M3, #182).
 *
 * WAMR at its pinned commit with WasmBox's patches
 * (unikernel/patches/wamr-*.patch), built with the aot kernel's WAMR
 * configuration (fuzz/build.sh checks the defines against
 * unikernel/app/wamr-sources-aot.uk), for Linux, under AddressSanitizer and
 * UBSan.
 *
 * Each input goes through what the guest does to a module before it runs it
 * (unikernel/app/main.c): load, walk the imports and the exports, set the WASI
 * arguments, instantiate with the guest's stack size and no app heap, tear
 * down. No module code may run here: WAMR runs the start function and an
 * exported _initialize or __post_instantiate inside instantiation, so a module
 * that has one is loaded and inspected but not instantiated. Otherwise the
 * campaign would fuzz the interpreter with endless loops, or, for AOT, execute
 * mutated native code.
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
#include "aot_runtime.h"
#endif

#define WASM_STACK (64 * 1024) /* unikernel/app/main.c */

static volatile size_t sink; /* the names are read, as the guest reads them */

#ifdef AOT
static const uint8_t magic[4] = {0x00, 'a', 'o', 't'};
#else
static const uint8_t magic[4] = {0x00, 'a', 's', 'm'};

/* Reads an unsigned LEB128 u32 at *p (< end); 0 on success. */
static int leb_u32(const uint8_t **p, const uint8_t *end, uint32_t *v)
{
	*v = 0;
	for (int shift = 0; shift < 35; shift += 7) {
		if (*p >= end)
			return -1;
		*v |= (uint32_t)(**p & 0x7f) << shift;
		if (!(*(*p)++ & 0x80))
			return 0;
	}
	return -1;
}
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

/*
 * Walks the imports and the exports as the guest does (imports_allowed,
 * runs_at_instantiation). 1 if instantiation would run module code.
 */
static int inspect(wasm_module_t module, const uint8_t *buf, uint32_t size)
{
	int32_t n = wasm_runtime_get_import_count(module);
	int runs = 0;

	for (int32_t i = 0; i < n; i++) {
		wasm_import_t imp;

		memset(&imp, 0, sizeof(imp));
		wasm_runtime_get_import_type(module, i, &imp);
		if (imp.module_name && imp.name)
			sink += strlen(imp.module_name) + strlen(imp.name);
	}
	n = wasm_runtime_get_export_count(module);
	for (int32_t i = 0; i < n; i++) {
		wasm_export_t e;

		memset(&e, 0, sizeof(e));
		wasm_runtime_get_export_type(module, i, &e);
		if (e.kind == WASM_IMPORT_EXPORT_KIND_FUNC && e.name &&
		    (!strcmp(e.name, "_initialize") ||
		     !strcmp(e.name, "__post_instantiate")))
			runs = 1;
	}
#ifdef AOT
	(void)buf;
	(void)size;
	if (((AOTModule *)module)->start_func_index != (uint32)-1)
		runs = 1;
#else
	{
		const uint8_t *p = buf + 8, *end = buf + size;

		if (size < 8)
			return 1;
		while (p < end) {
			uint8_t id = *p++;
			uint32_t len;

			if (leb_u32(&p, end, &len) || len > (size_t)(end - p))
				return 1;
			if (id == 8) /* start */
				return 1;
			p += len;
		}
	}
#endif
	return runs;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char error[128];
	wasm_module_t module;
	wasm_module_inst_t inst;
	InstantiationArgs iargs;
	uint8_t *buf;

	if (size < sizeof(magic) || memcmp(data, magic, sizeof(magic)) != 0 ||
	    size > UINT32_MAX)
		return -1; /* not this loader's input: keep it out of the corpus
			    */
	/* The loader may write to its buffer: a copy, as the guest's own. */
	buf = malloc(size);
	if (!buf)
		return 0;
	memcpy(buf, data, size);
	module = wasm_runtime_load(buf, (uint32_t)size, error, sizeof(error));
	if (module) {
		if (!inspect(module, buf, (uint32_t)size)) {
			wasm_runtime_set_wasi_args(module, NULL, 0, NULL, 0,
						   NULL, 0, NULL, 0);
			memset(&iargs, 0, sizeof(iargs));
			iargs.default_stack_size = WASM_STACK;
			iargs.host_managed_heap_size = 0;
			inst = wasm_runtime_instantiate_ex(
			    module, &iargs, error, sizeof(error));
			if (inst)
				wasm_runtime_deinstantiate(inst);
		}
		wasm_runtime_unload(module);
	}
	free(buf);
	return 0;
}
