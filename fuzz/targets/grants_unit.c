// SPDX-License-Identifier: Apache-2.0
/*
 * unikernel/app/uk_grants.c, unchanged, as one unit: its paths go to the
 * shim's root (fuzz/shim/fz_uk.h), its messages nowhere, and its archive
 * check is exported for the tree target (fuzz/README.md).
 */
#include "fz_uk.h"

static inline void fz_fprintf(FILE *f, const char *fmt, ...)
{
	(void)f;
	(void)fmt;
}
#define fprintf(...) fz_fprintf(__VA_ARGS__)
#define mkdir(path, mode) fz_mkdir(path, mode)
#define mount(src, path, fs, flags, data) fz_mount(src, path, fs, flags, data)
#define open(...) fz_open(__VA_ARGS__)
#define opendir(path) fz_opendir(path)
#define lstat(path, st) fz_lstat(path, st)

#include "../../unikernel/app/uk_grants.c"

#include "units.h"

int fz_archive_check(const uint8_t *a, uint64_t len, char *err, size_t errlen)
{
	return archive_check(a, len, 0, err, errlen);
}
