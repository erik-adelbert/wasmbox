// SPDX-License-Identifier: Apache-2.0
/*
 * The guest's grant-tree unpacker (unikernel/app/uk_grants.c, io-format.md's
 * tree region): one input is a tree region. As main.c does: grants_check on
 * the whole region, then grants_mount, which extracts each archive with
 * Unikraft's lib/ukcpio; then, as after a module's exit, grants_copy_out
 * writes each read-write grant back as an archive.
 *
 * Checked on top of the sanitizers and the shim's rules (every path the
 * extractor and the walk touch is under /grants, with no ".."): a region the
 * check accepts never asks the extractor for a link, and each archive written
 * back passes the guest's own archive check.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "fz_uk.h"
#include "uk_grants.h"
#include "uk_runio.h"
#include "units.h"

/* The tree records grants_copy_out writes, by grant. */
static struct {
	uint8_t *p;
	size_t len, room;
	int skipped, records;
} back[GRANTS_MAX];

int runio_tree(uint8_t flags, const void *p, size_t n)
{
	unsigned int i = flags & 0x7f;

	if (i >= GRANTS_MAX || !n || n > (1u << 30))
		fz_die("a tree record no grant can have");
	back[i].records++;
	if (flags & 0x80) {
		if (n != 16)
			fz_die("a skip record that isn't 16 bytes");
		back[i].skipped = 1;
		return 0;
	}
	if (n > back[i].room - back[i].len) {
		back[i].room = 2 * (back[i].len + n);
		back[i].p = realloc(back[i].p, back[i].room);
		if (!back[i].p)
			abort();
	}
	memcpy(back[i].p + back[i].len, p, n);
	back[i].len += n;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct grant g[GRANTS_MAX];
	uint8_t *tree = malloc(size ? size : 1);
	uint32_t i, n = 0;
	char err[160];

	if (!tree)
		abort();
	memcpy(tree, data, size);
	memset(g, 0, sizeof(g));
	memset(back, 0, sizeof(back));
	fz_root_reset();
	if (grants_check(tree, size, g, &n, err, sizeof(err)) ||
	    grants_mount(g, n, err, sizeof(err))) {
		if (fz_links())
			fz_die("the extractor was asked for a link");
		free(tree);
		return 0;
	}
	if (fz_links())
		fz_die("the extractor was asked for a link");
	/* main.c keeps the buffer; grants_mount says it may go. */
	free(tree);
	grants_copy_out(g, n, 1u << 30, "fuzz");
	for (i = 0; i < GRANTS_MAX; i++) {
		int rw = i < n && (g[i].flags & GRANT_RW);

		if (!rw && back[i].records)
			fz_die(
			    "tree records for a grant that isn't read-write");
		if (rw && !back[i].records)
			fz_die("no tree record for a read-write grant");
		if (rw && !back[i].skipped &&
		    fz_archive_check(back[i].p, back[i].len, err,
				     sizeof(err))) {
			fprintf(stderr, "fuzz: %s\n", err);
			fz_die(
			    "an archive written back fails the guest's check");
		}
		free(back[i].p);
	}
	return 0;
}
