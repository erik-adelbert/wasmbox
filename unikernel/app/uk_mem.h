/* SPDX-License-Identifier: Apache-2.0 */
/* Shared by uk_memmap.c and uk_malloc.c (#28). */
#ifndef WASMBOX_UK_MEM_H
#define WASMBOX_UK_MEM_H

/* Free RAM in bytes: frames neither mapped nor holding touched heap pages. */
unsigned long long wasmbox_free_ram(void);

#endif
