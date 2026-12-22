// SPDX-License-Identifier: Apache-2.0
/*
 * unikernel/app/uk_runio.c, unchanged, as one unit with what the input-disk
 * target needs from its file-scope state (fuzz/README.md).
 */
#include "../../unikernel/app/uk_runio.c"

#include "units.h"

/* A fresh guest: uk_runio.c's state as at boot. */
void fz_runio_reset(void)
{
	free(bounce);
	bounce = NULL;
	memset(&din, 0, sizeof(din));
	memset(&dout, 0, sizeof(dout));
	stdin_off = stdin_len = stdin_pos = 0;
	out_pos = 0;
	out_found = out_dropped = status_done = 0;
	stop_inst = NULL;
	out_cap = UINT64_MAX;
	out_over = 0;
	memset(tail, 0, sizeof(tail));
	memset(hsec, 0, sizeof(hsec));
	rec_hs = 0;
}

uint64_t fz_stdin_off(void) { return stdin_off; }

uint64_t fz_stdin_len(void) { return stdin_len; }

int fz_out_found(void) { return out_found; }
