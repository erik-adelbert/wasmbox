// SPDX-License-Identifier: Apache-2.0
/*
 * The guest's grant-tree unpacker (unikernel/app/uk_grants.c, io-format.md's
 * tree region): one input is a tree region. As main.c does: grants_check on
 * the whole region, then grants_mount, which extracts each archive with
 * Unikraft's lib/ukcpio; then, as after a module's exit, grants_copy_out
 * writes each read-write grant back as an archive. Each archive is handed to
 * the extractor in a buffer of exactly its size, so a read past its end is
 * seen. The copy-out runs three times: with a large budget, with a small
 * one, and onto an output disk that fails.
 *
 * Checked on top of the sanitizers and the shim's rules (every path the
 * extractor and the walk touch is under /grants, with no ".."): a region the
 * check accepts never asks the extractor for a link; only read-write grants
 * are written back, each as an archive or a skip record, within the budget,
 * and as a skip record when the disk fails; an archive written back passes
 * the guest's own check, and holds the entries that went in, with their
 * bytes (compared when no name comes twice in the archive that went in:
 * lib/ukcpio then renames).
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "fz_uk.h"
#include "uk_grants.h"
#include "uk_runio.h"
#include "units.h"

#define SMALL_BUDGET 600

/* The tree records grants_copy_out writes, by grant. */
static struct {
	uint8_t *p;
	size_t len, room;
	int skipped, records;
} back[GRANTS_MAX];
static int disk_fails;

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
	if (back[i].skipped)
		fz_die("an archive record after its grant's skip record");
	if (disk_fails)
		return -EIO;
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

/* An archive's entries. It passed the guest's check, so it parses. */
struct entry {
	const char *name;
	const uint8_t *data;
	uint32_t size;
	int dir, exec;
};

static uint32_t hex(const uint8_t *p)
{
	char s[9];

	memcpy(s, p, 8);
	s[8] = 0;
	return (uint32_t)strtoul(s, NULL, 16);
}

static int by_name(const void *a, const void *b)
{
	return strcmp(((const struct entry *)a)->name,
		      ((const struct entry *)b)->name);
}

/* Sorted by name; *dup: a name comes twice. */
static struct entry *entries(const uint8_t *a, size_t len, size_t *n, int *dup)
{
	struct entry *e = malloc((len / 112 + 1) * sizeof(*e));
	size_t pos = 0, i;

	if (!e)
		abort();
	*n = 0;
	for (;;) {
		uint32_t mode = hex(a + pos + 14), size = hex(a + pos + 54);
		uint32_t namesize = hex(a + pos + 94);
		const char *name = (const char *)a + pos + 110;

		pos = (pos + 110 + namesize + 3) & ~(size_t)3;
		if (!strcmp(name, "TRAILER!!!"))
			break;
		e[*n] = (struct entry){name, a + pos, size,
				       (mode & 0170000) == 0040000,
				       !!(mode & 0111)};
		++*n;
		pos = (pos + size + 3) & ~(size_t)3;
	}
	qsort(e, *n, sizeof(*e), by_name);
	*dup = 0;
	for (i = 1; i < *n; i++)
		*dup |= !strcmp(e[i - 1].name, e[i].name);
	return e;
}

/* The archive written back holds what went in. */
static void same(const uint8_t *in, size_t in_len, const uint8_t *out,
		 size_t out_len)
{
	size_t n, m, i;
	int dup, dup2;
	struct entry *a = entries(in, in_len, &n, &dup);
	struct entry *b = entries(out, out_len, &m, &dup2);

	if (dup2)
		fz_die("a name twice in an archive written back");
	for (i = 0; !dup && i < n; i++) {
		if (n != m || strcmp(a[i].name, b[i].name) ||
		    a[i].dir != b[i].dir)
			fz_die("an archive written back has other entries");
		if (!a[i].dir &&
		    (a[i].exec != b[i].exec || a[i].size != b[i].size ||
		     memcmp(a[i].data, b[i].data, a[i].size)))
			fz_die(
			    "a file written back isn't the file that went in");
	}
	if (!dup && n != m)
		fz_die("an archive written back has other entries");
	free(a);
	free(b);
}

/* One copy-out of the mounted grants, and what must hold after it. */
static void copy_out(const struct grant *g, uint32_t n, uint8_t **arc,
		     uint64_t budget, int fails)
{
	uint64_t wrote = 0;
	char err[160];
	uint32_t i;

	memset(back, 0, sizeof(back));
	disk_fails = fails;
	grants_copy_out(g, n, budget, "fuzz");
	for (i = 0; i < GRANTS_MAX; i++) {
		int rw = i < n && (g[i].flags & GRANT_RW);

		if (!rw && back[i].records)
			fz_die(
			    "tree records for a grant that isn't read-write");
		if (rw && !back[i].records)
			fz_die("no tree record for a read-write grant");
		if (rw && fails && !back[i].skipped)
			fz_die("no skip record after the output disk failed");
		if (rw && !back[i].skipped) {
			if (fz_archive_check(back[i].p, back[i].len, err,
					     sizeof(err))) {
				fprintf(stderr, "fuzz: %s\n", err);
				fz_die("an archive written back fails the "
				       "guest's check");
			}
			same(arc[i], g[i].archive_len, back[i].p, back[i].len);
			wrote += back[i].len;
		}
		free(back[i].p);
	}
	if (wrote > budget)
		fz_die("the copy-out wrote more than its budget");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct grant g[GRANTS_MAX];
	uint8_t *arc[GRANTS_MAX] = {NULL};
	uint8_t *tree = malloc(size ? size : 1);
	uint32_t i, n = 0;
	char err[160];

	if (!tree)
		abort();
	memcpy(tree, data, size);
	memset(g, 0, sizeof(g));
	memset(back, 0, sizeof(back));
	fz_root_reset();
	if (grants_check(tree, size, g, &n, err, sizeof(err))) {
		free(tree);
		return 0;
	}
	/* Each archive alone in a buffer of its size, then the region freed:
	 * the extractor may read nothing else. */
	for (i = 0; i < n; i++) {
		arc[i] = malloc(g[i].archive_len ? g[i].archive_len : 1);
		if (!arc[i])
			abort();
		memcpy(arc[i], g[i].archive, g[i].archive_len);
		g[i].archive = arc[i];
	}
	free(tree);
	if (!grants_mount(g, n, err, sizeof(err))) {
		copy_out(g, n, arc, 1u << 30, 0);
		copy_out(g, n, arc, SMALL_BUDGET, 0);
		copy_out(g, n, arc, 1u << 30, 1);
	}
	if (fz_links())
		fz_die("the extractor was asked for a link");
	for (i = 0; i < n; i++)
		free(arc[i]);
	return 0;
}
