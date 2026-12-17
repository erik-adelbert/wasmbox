/* SPDX-License-Identifier: Apache-2.0 */
/* Directory grants (ADR 0007 section 2): the input disk's tree region. */
#ifndef WASMBOX_UK_GRANTS_H
#define WASMBOX_UK_GRANTS_H

#include <stddef.h>
#include <stdint.h>

#define GRANTS_MAX 8
#define GRANT_PATH_MAX 255
#define GRANT_RW 1 /* entry flag: read-write (ADR 0007 step 3, refused) */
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

#endif
