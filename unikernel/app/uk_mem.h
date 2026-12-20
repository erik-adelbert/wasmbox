/* SPDX-License-Identifier: Apache-2.0 */
/* Shared by uk_memmap.c and uk_malloc.c (#28). */
#ifndef WASMBOX_UK_MEM_H
#define WASMBOX_UK_MEM_H

/* Free RAM in bytes: frames neither mapped nor holding touched heap pages. */
unsigned long long wasmbox_free_ram(void);

#ifdef WASMBOX_AOT
/*
 * Sealed exec (ADR 0009 decision 8), uk_memmap.c: main.c brackets
 * wasm_runtime_load() with these. Between them, os_mmap() records its
 * mappings, and os_mprotect() may grant execute once, inside one of them.
 */
void wasmbox_load_begin(void);
void wasmbox_load_end(void);
#endif

#endif
