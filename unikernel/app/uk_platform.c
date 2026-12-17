/* SPDX-License-Identifier: Apache-2.0 */
/*
 * WAMR platform glue for Unikraft (ADR 0002).
 *
 * os_thread_get_stack_boundary() returns the lowest address WAMR may let the
 * stack reach. WAMR's interpreter compares the stack pointer with it (plus its
 * own 3 KiB margin) when a wasm function is entered, and raises "native stack
 * overflow" instead of running off the stack. WAMR's POSIX version only works
 * under __linux__, which Unikraft undefines, and would return NULL, which
 * makes WAMR skip the check entirely.
 */
#include <stddef.h> /* before WAMR's headers: musl then defines offsetof first */
#include <stdint.h>
#include <uk/thread.h>

#include "platform_api_vmcore.h"

/*
 * Unikraft thread stacks here have no guard page below them (plain heap
 * memory), so an overshoot would silently corrupt the heap. WAMR checks only
 * at function entry, and host code (WASI, libc) runs below that point: keep a
 * reserve that no check-free code path is expected to exceed.
 */
#define WASMBOX_STACK_RESERVE (64 * 1024)

uint8 *os_thread_get_stack_boundary(void)
{
	struct uk_thread *t = uk_thread_current();

	if (!t || !t->_mem.stack)
		return NULL; /* main.c refuses to run without a bound */
#ifdef WASMBOX_TEST_TIGHT_STACK_BOUND
	/* Test build only (tests/run-tests.sh, "tight" kernel): a bound 2 KiB
	 * below the caller's frame.
	 */
	return (uint8 *)((uintptr_t)__builtin_frame_address(0) - 2 * 1024);
#else
	return (uint8 *)t->_mem.stack + WASMBOX_STACK_RESERVE;
#endif
}
