/* SPDX-License-Identifier: Apache-2.0 */
/* Directory grants (ADR 0007 section 2): the input disk's tree region. */
#ifndef WASMBOX_UK_GRANTS_H
#define WASMBOX_UK_GRANTS_H

#include <stddef.h>
#include <stdint.h>

#define GRANTS_MAX 8
#define GRANT_PATH_MAX 255
#define GRANT_RW                                                               \
	1 /* entry flag: read-write, copied out (ADR 0007 section 3)           \
	   */
#define GRANTS_ROOT "/grants"

struct grant {
	uint32_t flags, path_len;
	uint64_t archive_len;
	const uint8_t *archive; /* inside the tree buffer, until mounted */
	char path[GRANT_PATH_MAX + 1]; /* the guest path the module sees */
	char mnt[32];		       /* /grants/N */
	char map[GRANT_PATH_MAX + 40]; /* "path::/grants/N", for WAMR */
};

/*
 * Check a whole tree region (io-format.md) before anything is extracted:
 * the table, every guest path (absolute, normalised, no ':', none nesting
 * another) and every archive (newc, relative names without "." or "..",
 * regular files and directories only, no hard links, within bounds). Fills
 * out[0..*count). Returns 0, or -EINVAL with err set.
 */
int grants_check(const uint8_t *tree, uint64_t len, struct grant *out,
		 uint32_t *count, char *err, size_t errlen);

/*
 * Mount each grant on its own ramfs at /grants/N, extract its archive, make
 * a read-only grant's mount read-only, and fill g[i].map. After it returns,
 * the tree buffer is no longer needed.
 */
int grants_mount(struct grant *g, uint32_t count, char *err, size_t errlen);

/* Why a :rw grant wasn't copied out: the reason in its skip record. */
#define COPY_OUT_OVER 1	 /* over the -T budget */
#define COPY_OUT_ERROR 2 /* the walk failed: errno attached */

/*
 * After the module exited: write each :rw grant back as a newc archive in
 * tree records (io-format.md), flags = the grant's index. A grant that
 * doesn't fit in what is left of `budget` bytes, or whose walk fails, gets a
 * skip record instead (flags = index | 0x80), which also voids any records
 * of it before. Only regular files and directories go out; the host treats
 * the archive as hostile all the same.
 */
void grants_copy_out(const struct grant *g, uint32_t count, uint64_t budget,
		     const char *pfx);

#endif
