// SPDX-License-Identifier: Apache-2.0
/*
 * The guest's input-disk parser (unikernel/app/uk_runio.c, io-format.md): one
 * input is an input disk. As main.c does: runio_init reads the header, argv,
 * env, the module and the tree region; a refused disk gets a refused status;
 * an accepted one has its tree region checked (grants_check), its stdin read
 * to the end, then output: stream writes, tree records as a copy-out writes
 * them, and the status. How much is written depends on the input: a few
 * kilobytes, or past the output disk's cap.
 *
 * Checked on top of the sanitizers, and the shim's own rules (no request out
 * of a device's range, no write to the input disk): stdin gives its region's
 * bytes, and the output disk holds exactly the log the calls should leave
 * (io-format.md): a record per write, in order, each with the bytes written;
 * past the cap the one that crossed it cut short and nothing more; a tree
 * record refused if and only if it doesn't fit the disk; one status record with
 * the kind and code given, truncated if and only if output was dropped; zero
 * after it.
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
#define RESERVE 16 /* the status record's room */

/* What the target asked for, in order: the log the output disk must hold. */
#define WANT_MAX 16
static struct {
	uint8_t type, flags; /* 1 stdout, 2 stderr, 4 tree */
	uint8_t *p;
	size_t len;
} want[WANT_MAX];
static unsigned int nwant;
static uint8_t pool[4 * OUT_BYTES];
static size_t pool_len;

static const uint8_t zeros[OUT_BYTES];

static void die_if(int cond, const char *why)
{
	if (cond)
		fz_die(why);
}

static void expect(uint8_t type, uint8_t flags, const struct iovec *iov,
		   size_t n)
{
	size_t i;

	die_if(nwant == WANT_MAX, "the target wrote more than it keeps");
	want[nwant].type = type;
	want[nwant].flags = flags;
	want[nwant].p = pool + pool_len;
	want[nwant].len = 0;
	for (i = 0; i < n; i++) {
		die_if(pool_len + iov[i].iov_len > sizeof(pool),
		       "the target wrote more than it keeps");
		memcpy(pool + pool_len, iov[i].iov_base, iov[i].iov_len);
		pool_len += iov[i].iov_len;
		want[nwant].len += iov[i].iov_len;
	}
	if (want[nwant].len) /* an empty write leaves no record */
		nwant++;
}

/* A module's write to stdout (1) or stderr (2). */
static void put(int fd, uint8_t stream, const struct iovec *iov, size_t n)
{
	const struct uk_file *f = fz_file(fd);
	ssize_t total = 0;
	size_t i;

	die_if(!f, "no file behind a stream's descriptor");
	for (i = 0; i < n; i++)
		total += (ssize_t)iov[i].iov_len;
	expect(stream, 0, iov, n);
	die_if(f->ops->write(f, iov, n, 0, 0) != total,
	       "a write to a stream was short or failed");
}

/* A tree record, as grants_copy_out writes one. pos: the log's end. */
static void tree(uint8_t flags, uint8_t *p, size_t n, size_t *pos)
{
	struct iovec iov = {p, n};
	int fits = *pos + 8 + n <= OUT_BYTES - RESERVE;
	int rc = runio_tree(flags, p, n);

	die_if(rc != (fits ? 0 : -ENOSPC),
	       "runio_tree's result isn't whether the record fits");
	if (fits) {
		expect(4, flags, &iov, 1);
		*pos += 8 + n;
	}
}

/* Returns the status the run ends with: its kind, and in *code its code. */
static int use(struct runio *r, const uint8_t *in, uint64_t cap, uint32_t *code)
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
	struct iovec none = {a, 0};
	struct iovec big = {chunk, sizeof(chunk)};
	size_t pos = 0;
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
	/* stdin, to its end: the region's bytes. */
	die_if(!f, "no file behind stdin's descriptor");
	while ((k = f->ops->read(f, two, 2, 0, 0)) > 0) {
		for (i = 0; i < (uint32_t)k; i++) {
			uint8_t c = i < sizeof(a) ? a[i] : b[i - sizeof(a)];

			die_if(c != in[fz_stdin_off() + got + i],
			       "stdin isn't its region's bytes");
			sum += c;
		}
		got += (uint64_t)k;
	}
	die_if(k < 0 || got != fz_stdin_len(), "stdin isn't its region");
	/* Output. Every run: small records on both streams. */
	memset(a, 'a' + (int)(sum % 26), sizeof(a));
	memset(b, 'b', sizeof(b));
	memset(chunk, 'c', sizeof(chunk));
	put(r->fd_out, 1, three, 3);
	put(r->fd_err, 2, two, 2);
	put(r->fd_out, 1, &none, 1);
	if (sum % 3 == 0) { /* and past the disk's cap, whatever -o is */
		put(r->fd_out, 1, &big, 1);
		put(r->fd_err, 2, two, 1);
		put(r->fd_out, 1, &big, 1);
		put(r->fd_err, 2, three, 3);
	}
	die_if(!!fz_exceptions(0) != !!runio_output_over(),
	       "the module is stopped if and only if its output is over");
	if (runio_output_over())
		return RUNIO_KIND_OUTPUT;
	/* The module exited: tree records, as a copy-out's. They aren't
	 * bound by -o. One that can't fit the disk is refused. */
	for (i = 0; i < nwant; i++)
		pos += 8 + want[i].len;
	die_if(pos > cap, "output past the cap wasn't stopped");
	tree(0, b, 1000, &pos);
	tree(0x81, a, sizeof(a), &pos);
	if (sum % 3 == 1) {
		/* One that ends within two bytes of the last that fits. */
		size_t fill = OUT_BYTES - RESERVE - pos - 8 - sizeof(chunk) - 8;

		tree(2, chunk, sizeof(chunk), &pos);
		tree(2, chunk, fill + sum % 5 - 2, &pos);
		tree(7, b, 16, &pos);
	}
	*code = (uint32_t)sum;
	return RUNIO_KIND_EXIT;
}

/* The output disk: the expected records from 0, the one that crossed the cap
 * cut short and none after it, then the status record, then zero. */
static void check_log(const uint8_t *out, uint64_t cap, int kind, uint32_t code)
{
	size_t pos = 0;
	unsigned int i;
	int cut = 0;
	uint32_t v;

	for (i = 0; i < nwant && !cut; i++) {
		size_t len = want[i].len;

		if (want[i].type != 4 && pos + 8 + len > cap) {
			cut = 1; /* what fits, if a byte does */
			if (pos + 8 >= cap)
				break;
			len = cap - pos - 8;
		}
		die_if(out[pos] != want[i].type ||
			   out[pos + 1] != want[i].flags || out[pos + 2] ||
			   out[pos + 3],
		       "log: a record's header isn't the write's");
		memcpy(&v, out + pos + 4, 4); /* little-endian: AArch64 */
		die_if(v != len, "log: a record's length isn't the write's");
		die_if(memcmp(out + pos + 8, want[i].p, len),
		       "log: a record's bytes aren't the write's");
		pos += 8 + len;
	}
	die_if(cut != runio_output_over(),
	       "log: output is over if and only if a write crossed the cap");
	if (!fz_out_found()) {
		die_if(kind != RUNIO_KIND_REFUSED || nwant,
		       "a run without its output disk");
	} else {
		die_if(pos + RESERVE > OUT_BYTES,
		       "log: no room for the status");
		die_if(out[pos] != 3 || out[pos + 1] != cut || out[pos + 2] ||
			   out[pos + 3],
		       "log: the status record's header");
		memcpy(&v, out + pos + 4, 4);
		die_if(v != 8, "log: the status record's length");
		memcpy(&v, out + pos + 8, 4);
		die_if(v != code, "log: the status record's code");
		memcpy(&v, out + pos + 12, 4);
		die_if(v != (uint32_t)kind, "log: the status record's kind");
		pos += RESERVE;
	}
	die_if(memcmp(out + pos, zeros, OUT_BYTES - pos),
	       "log: bytes after the status record");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	size_t sectors = (size + SECTOR - 1) / SECTOR;
	uint8_t *in = calloc(sectors ? sectors : 1, SECTOR);
	uint8_t *out = calloc(OUT_SECTORS, SECTOR);
	uint64_t cap = OUT_BYTES - RESERVE;
	int rc, kind = RUNIO_KIND_REFUSED;
	uint32_t code = 0;
	struct runio r;
	char err[128];

	if (!in || !out)
		abort();
	memcpy(in, data, size);
	fz_disks(in, sectors, out, OUT_SECTORS);
	fz_files_reset();
	fz_runio_reset();
	fz_exceptions(1);
	nwant = 0;
	pool_len = 0;
	rc = runio_init(&r, err, sizeof(err));
	die_if(rc > 0, "runio_init found no block device");
	if (rc == 0) {
		if (r.has_params && r.out_cap < cap)
			cap = r.out_cap;
		kind = use(&r, in, cap, &code);
	}
	runio_status(kind, code);
	check_log(out, cap, kind, code);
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
