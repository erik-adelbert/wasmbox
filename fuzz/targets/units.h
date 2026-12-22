/* SPDX-License-Identifier: Apache-2.0 */
/* What runio_unit.c and grants_unit.c add to the guest's files. */
#ifndef FZ_UNITS_H
#define FZ_UNITS_H

#include <stddef.h>
#include <stdint.h>

void fz_runio_reset(void);
/* The stdin region on the input disk. */
uint64_t fz_stdin_off(void);
uint64_t fz_stdin_len(void);
int fz_out_found(void);
int fz_archive_check(const uint8_t *a, uint64_t len, char *err, size_t errlen);

#endif
