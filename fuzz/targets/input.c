// SPDX-License-Identifier: Apache-2.0
/*
 * The guest's input-disk parser (unikernel/app/uk_runio.c, io-format.md): one
 * input is an input disk. As main.c does: runio_init reads the header, argv,
 * env, the module and the tree region; a refused disk gets a refused status;
 * an accepted one has its tree region checked (grants_check), its stdin read
 * to the end, and output written past the output disk's cap.
 *
 * Checked on top of the sanitizers, and the shim's own rules (no request out
 * of a device's range, no write to the input disk): stdin gives the region's
 * bytes, and the output disk holds a well-formed log (io-format.md) that ends
 * in one status record, each stream's bytes a prefix of what was written, all
 * of it unless the status says truncated.
 *
 * Built twice: fuzz-input takes versions 1 and 2 as the product kernel does,
 * fuzz-input-aot (-DWASMBOX_AOT) version 3 as the aot kernel does.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "fz_uk.h"
#include "uk_grants.h"
#include "uk_runio.h"
#include "units.h"

#define SECTOR 512
#define OUT_SECTORS 128 /* 64 KiB: its cap is in reach of a few writes */
#define OUT_BYTES (OUT_SECTORS * SECTOR)

/* What the target wrote to each stream (1 stdout, 2 stderr). */
static uint8_t want[3][4 * OUT_BYTES];
static size_t want_len[3];

static void die_if(int cond, const char *why)
{
	if (cond)
		fz_die(why);
}

static void put(int fd, int stream, const struct iovec *iov, size_t n)
{
	const struct uk_file *f = fz_file(fd);
	ssize_t k, total = 0;
	size_t i;

	die_if(!f, "no file behind a stream's descriptor");
	for (i = 0; i < n; i++) {
		die_if(want_len[stream] + iov[i].iov_len > sizeof(want[0]),
		       "the target wrote more than it keeps");
		memcpy(want[stream] + want_len[stream], iov[i].iov_base,
		       iov[i].iov_len);
		want_len[stream] += iov[i].iov_len;
		total += (ssize_t)iov[i].iov_len;
	}
	k = f->ops->write(f, iov, n, 0, 0);
	die_if(k != total, "a write to a stream was short or failed");
}

static void use(struct runio *r)
{
	static struct grant grants[GRANTS_MAX];
	static uint8_t chunk[40000];
	const struct uk_file *f = fz_file(r->fd_in);
	uint64_t got = 0, sum = 0;
	uint32_t i, n = 0;
	char err[160];
	uint8_t a[7], b[4096];
	struct iovec two[2] = {{a, sizeof(a)}, {b, sizeof(b)}};
	struct iovec three[3] = {{a, 3}, {b, 0}, {b, 600}};
	struct iovec big = {chunk, sizeof(chunk)};
	ssize_t k;

	if (r->has_params)
		runio_set_out_cap(r->out_cap);
	runio_stop_on_overflow(r); /* any pointer: the shim only counts */
	/* Every byte the parser handed over is readable. */
	die_if(!r->argc || r->argv[r->argc], "argv isn't a vector of argc");
	die_if(r->envp[r->envc] != NULL, "envp isn't a vector of envc");
	for (i = 0; i < r->argc; i++)
		sum += strlen(r->argv[i]);
	for (i = 0; i < r->envc; i++)
		sum += strlen(r->envp[i]);
	for (i = 0; i < r->module_size; i++)
		sum += r->module[i];
	if (r->tree)
		sum += (uint64_t)grants_check(r->tree, r->tree_size, grants, &n,
					      err, sizeof(err));
	/* stdin, to its end. */
	die_if(!f, "no file behind stdin's descriptor");
	while ((k = f->ops->read(f, two, 2, 0, 0)) > 0) {
		for (i = 0; i < (uint32_t)k; i++)
			sum += i < sizeof(a) ? a[i] : b[i - sizeof(a)];
		got += (uint64_t)k;
	}
	die_if(k < 0 || got != fz_stdin_len(), "stdin isn't its region");
	/* Output: small records on both streams, then past the cap. */
	memset(a, 'a' + (int)(sum % 26), sizeof(a));
	memset(b, 'b', sizeof(b));
	memset(chunk, 'c', sizeof(chunk));
	put(r->fd_out, 1, three, 3);
	put(r->fd_err, 2, two, 2);
	put(r->fd_out, 1, &big, 1);
	put(r->fd_err, 2, two, 1);
	put(r->fd_out, 1, &big, 1);
	put(r->fd_err, 2, three, 3);
	die_if(!!fz_exceptions(0) != !!runio_output_over(),
	       "the module is stopped if and only if its output is over");
	runio_status(runio_output_over() ? RUNIO_KIND_OUTPUT : RUNIO_KIND_EXIT,
		     0);
}

/* The output disk: records from 0, one status record last, the streams'
 * bytes as written. */
static void check_log(const uint8_t *out, uint64_t cap)
{
	size_t pos = 0, seen[3] = {0, 0, 0};
	int status = 0, truncated = 0;

	while (pos + 8 <= OUT_BYTES && out[pos]) {
		uint8_t type = out[pos], flags = out[pos + 1];
		uint32_t len;

		memcpy(&len, out + pos + 4, 4); /* little-endian: AArch64 */
		die_if(out[pos + 2] || out[pos + 3],
		       "log: a record's zero field");
		die_if(len > OUT_BYTES - pos - 8,
		       "log: a record past the disk");
		pos += 8;
		if (type == 3) {
			die_if(len != 8, "log: the status record's length");
			truncated = flags & 1;
			die_if(flags & ~1, "log: the status record's flags");
			status = 1;
			break;
		}
		die_if(type != 1 && type != 2, "log: a record's type");
		die_if(flags || !len, "log: an empty or flagged stream record");
		die_if(pos + len > cap, "log: stream output past the cap");
		die_if(len > want_len[type] - seen[type] ||
			   memcmp(out + pos, want[type] + seen[type], len),
		       "log: a stream's bytes aren't what was written");
		seen[type] += len;
		pos += len;
	}
	die_if(status != fz_out_found(),
	       "log: no status record, or one too many");
	die_if(status && !truncated &&
		   (seen[1] != want_len[1] || seen[2] != want_len[2]),
	       "log: output is missing and the status doesn't say truncated");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	size_t sectors = (size + SECTOR - 1) / SECTOR;
	uint8_t *in = calloc(sectors ? sectors : 1, SECTOR);
	uint8_t *out = calloc(OUT_SECTORS, SECTOR);
	uint64_t cap = OUT_BYTES - 16;
	struct runio r;
	char err[128];
	int rc;

	if (!in || !out)
		abort();
	memcpy(in, data, size);
	fz_disks(in, sectors, out, OUT_SECTORS);
	fz_files_reset();
	fz_runio_reset();
	fz_exceptions(1);
	want_len[1] = want_len[2] = 0;
	rc = runio_init(&r, err, sizeof(err));
	die_if(rc > 0, "runio_init found no block device");
	if (rc < 0) {
		runio_status(RUNIO_KIND_REFUSED, 0);
	} else {
		if (r.has_params && r.out_cap < cap)
			cap = r.out_cap;
		use(&r);
	}
	check_log(out, cap);
	if (r.argv)
		free(r.argv[0]);
	free(r.argv);
	if (r.envp)
		free(r.envp[0]);
	free(r.envp);
	free(r.module);
	free(r.tree);
	fz_runio_reset();
	free(in);
	free(out);
	return 0;
}
