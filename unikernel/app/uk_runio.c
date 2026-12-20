/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Run I/O over two virtio-blk disks (ADR 0004, unikernel/io-format.md).
 *
 * Input disk (read-only): header, region table, argv/env/stdin/module.
 * Output disk (writable): append-only stdout/stderr records, then a status
 * record. The input is validated with the rules of io-format.md (the Python
 * reference is unikernel/host/wbio.py, check_input). The module's stdio are
 * ukfile objects: stdin reads its region lazily, stdout and stderr append
 * records as the module writes.
 *
 * Probe findings (design/research/m2-io/): disks are identified by flag and
 * magic, never by index (QEMU's virt enumerates virtio-mmio in reverse);
 * I/O is submitted and polled (uk_blkdev_sync_io needs a callback).
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <uk/alloc.h>
#include <uk/blkdev.h>
#include <uk/file.h>
#include <uk/file/nops.h>
#include <uk/posix-fd.h>
#include <uk/posix-fdtab.h>

#include "uk_runio.h"
#include "wasm_export.h"

#define SECTOR 512
#define CHUNK_SECTORS 64 /* bounce buffer: 32 KiB */
#define MAX_REGIONS 8
#define MAX_STRINGS_BYTES (64 * 1024) /* argv and env regions, each */
#define REC_HDR 8
#define MAX_RECORD (1u << 30) /* io-format.md: larger writes are short */
#define STATUS_RESERVE 16
#define REC_STDOUT 1
#define REC_STDERR 2
#define REC_STATUS 3
#define REC_TREE 4
#define STATUS_TRUNCATED 1

enum { R_ARGV = 1, R_ENV, R_STDIN, R_MODULE, R_TREE };
#define MAX_TREE_BYTES (1ull << 30) /* io-format.md: the tree region */
/* io-format.md, version 2: the run's parameters, after the region table. */
#define P_TAG 256
#define P_MEMORY 272
#define P_OUT_CAP 280
#define P_TREE_CAP 288
#define P_FUEL 296
#define P_END 300
/* Version 3, the AOT mark (ADR 0009 decision 3): version 2, then aot. */
#define P_AOT 300
#define P_AOT_END 304
/* The aot kernel takes version 3 only; the others, 1 and 2. */
#ifdef WASMBOX_AOT
#define VERSION_OK(v) ((v) == 3)
#define P_LAST P_AOT_END
#else
#define VERSION_OK(v) ((v) == 1 || (v) == 2)
#define P_LAST P_END
#endif

static const char IN_MAGIC[8] = {'W', 'B', 'X', 'I', 'N', 0, 0, 1};

struct disk {
	struct uk_blkdev *dev;
	__sector sectors;
	uint64_t size;
	__sector max_req;
};

static struct disk din, dout;
static uint8_t *bounce; /* CHUNK_SECTORS sectors, page-aligned */
static uint64_t stdin_off, stdin_len, stdin_pos;
static uint64_t out_pos; /* next record offset on the output disk */
static int out_found, out_dropped, status_done;
static wasm_module_inst_t stop_inst;  /* runio_stop_on_overflow() */
static uint64_t out_cap = UINT64_MAX; /* runio_set_out_cap() */
static int out_over; /* a write crossed the cap: sticky (#41) */

static void errf(char *err, size_t n, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(err, n, fmt, ap);
	va_end(ap);
}

static uint32_t le32(const uint8_t *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
	       (uint32_t)p[3] << 24;
}

static uint64_t le64(const uint8_t *p)
{
	return (uint64_t)le32(p) | (uint64_t)le32(p + 4) << 32;
}

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = v;
	p[1] = v >> 8;
	p[2] = v >> 16;
	p[3] = v >> 24;
}

/* One request, polled to completion (no interrupts, no callback). */
static int blk_io(struct disk *d, enum uk_blkreq_op op, __sector s, __sector n,
		  void *buf)
{
	struct uk_blkreq req;
	int rc;

	uk_blkreq_init(&req, op, s, n, buf, NULL, NULL);
	rc = uk_blkdev_queue_submit_one(d->dev, 0, &req);
	if (!uk_blkdev_status_successful(rc))
		return rc < 0 ? rc : -EIO;
	while (!uk_blkreq_is_done(&req))
		uk_blkdev_queue_finish_reqs(d->dev, 0);
	return req.result < 0 ? req.result : 0;
}

/* Read n sectors from s through the bounce buffer into dst. */
static int blk_read(struct disk *d, __sector s, __sector n, uint8_t *dst)
{
	while (n) {
		__sector k = n < d->max_req ? n : d->max_req;
		int rc;

		if (k > CHUNK_SECTORS)
			k = CHUNK_SECTORS;
		rc = blk_io(d, UK_BLKREQ_READ, s, k, bounce);
		if (rc)
			return rc;
		memcpy(dst, bounce, k * SECTOR);
		dst += k * SECTOR;
		s += k;
		n -= k;
	}
	return 0;
}

/* Read [off, off + len) of the input disk into dst (len bytes). */
static int disk_read_bytes(uint64_t off, uint64_t len, uint8_t *dst)
{
	while (len) {
		__sector s = off / SECTOR;
		size_t skip = off % SECTOR;
		__sector most =
		    din.max_req < CHUNK_SECTORS ? din.max_req : CHUNK_SECTORS;
		size_t avail = most * SECTOR - skip;
		size_t k = len < avail ? len : avail;
		__sector n = (skip + k + SECTOR - 1) / SECTOR;
		int rc = blk_io(&din, UK_BLKREQ_READ, s, n, bounce);

		if (rc)
			return rc;
		memcpy(dst, bounce + skip, k);
		dst += k;
		off += k;
		len -= k;
	}
	return 0;
}

static int disk_setup(struct uk_blkdev *dev, struct disk *d)
{
	struct uk_blkdev_conf conf = {.nb_queues = 1};
	struct uk_blkdev_queue_conf qc = {.a = uk_alloc_get_default()};
	struct uk_blkdev_queue_info qi;
	const struct uk_blkdev_cap *cap;
	int rc;

	if ((rc = uk_blkdev_configure(dev, &conf)) ||
	    (rc = uk_blkdev_queue_get_info(dev, 0, &qi)) ||
	    (rc = uk_blkdev_queue_configure(dev, 0, qi.nb_max, &qc)) ||
	    (rc = uk_blkdev_start(dev)))
		return rc < 0 ? rc : -EIO;
	cap = uk_blkdev_capabilities(dev);
	if (cap->ssize != SECTOR || !cap->sectors || !cap->max_sectors_per_req)
		return -EINVAL;
	d->dev = dev;
	d->sectors = cap->sectors;
	d->size = (uint64_t)cap->sectors * SECTOR;
	d->max_req = cap->max_sectors_per_req;
	return 0;
}

/* Find the input (read-only, magic) and output (the writable one) disks. */
static int disks_find(char *err, size_t errlen)
{
	unsigned int n = uk_blkdev_count();
	int rc;

	if (n != 2) {
		errf(err, errlen, "%u block devices, want 2", n);
		return -ENODEV;
	}
	for (unsigned int i = 0; i < n; i++) {
		struct uk_blkdev *dev = uk_blkdev_get(i);
		struct disk d;
		int ro;

		if (!dev || (rc = disk_setup(dev, &d))) {
			errf(err, errlen, "block device %u: setup failed", i);
			return -EIO;
		}
		ro = uk_blkdev_capabilities(dev)->mode == O_RDONLY;
		if (ro) {
			if (din.dev) {
				errf(err, errlen, "two read-only disks");
				return -EINVAL;
			}
			din = d;
		} else {
			if (dout.dev) {
				errf(err, errlen, "two writable disks");
				return -EINVAL;
			}
			dout = d;
		}
	}
	out_found = dout.dev != NULL;
	if (!din.dev || !dout.dev) {
		errf(err, errlen, "need one read-only and one writable disk");
		return -EINVAL;
	}
	if (dout.size < SECTOR || dout.size - STATUS_RESERVE < REC_HDR) {
		errf(err, errlen, "output disk too small");
		return -EINVAL;
	}
	return 0;
}

struct region {
	uint64_t off, len;
	int present;
};

/* io-format.md, input disk: every rule, in check_input's order. */
static int params_check(const uint8_t *h, struct runio *r, char *err,
			size_t errlen)
{
	size_t n = 0;

	while (n < 16 && h[P_TAG + n]) {
		uint8_t c = h[P_TAG + n];

		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
			return errf(err, errlen, "params: tag"), -EINVAL;
		r->tag[n++] = (char)c;
	}
	r->tag[n] = 0;
	if (!n)
		return errf(err, errlen, "params: tag"), -EINVAL;
	for (size_t i = P_TAG + n; i < P_TAG + 16; i++)
		if (h[i])
			return errf(err, errlen, "params: tag"), -EINVAL;
	r->memory = le64(h + P_MEMORY);
	if (r->memory < 65536 || r->memory > (1ULL << 32) || r->memory % 65536)
		return errf(err, errlen, "params: memory"), -EINVAL;
	r->out_cap = le64(h + P_OUT_CAP);
	r->tree_cap = le64(h + P_TREE_CAP);
	r->fuel = le32(h + P_FUEL);
	if (r->fuel > INT_MAX)
		return errf(err, errlen, "params: fuel"), -EINVAL;
#ifdef WASMBOX_AOT
	if (le32(h + P_AOT) != 1)
		return errf(err, errlen, "params: aot"), -EINVAL;
	if (r->fuel) /* WAMR meters only the interpreter */
		return errf(err, errlen, "params: fuel in an AOT run"), -EINVAL;
#endif
	r->has_params = 1;
	return 0;
}

static int header_check(const uint8_t *h, struct region *reg, struct runio *r,
			char *err, size_t errlen)
{
	uint32_t count, version;
	uint64_t size, prev_end = SECTOR;
	size_t table_end;
	int rc;

	if (memcmp(h, IN_MAGIC, sizeof(IN_MAGIC)))
		return errf(err, errlen, "bad magic"), -EINVAL;
	version = le32(h + 8);
	if (!VERSION_OK(version))
		return errf(err, errlen, "unsupported version"), -EINVAL;
	count = le32(h + 12);
	if (count < 1 || count > MAX_REGIONS)
		return errf(err, errlen, "region count %u", count), -EINVAL;
	size = le64(h + 16);
	if (size != din.size)
		return errf(err, errlen, "disk_size is not the device size"),
		       -EINVAL;
	table_end = 64 + (size_t)count * 24;
	/* Versions 2 and 3: bytes P_TAG..P_LAST are the parameters (the table
	 * ends by 64 + 8 * 24 = 256). Every other byte past the fields is
	 * zero. */
	for (size_t i = 24; i < SECTOR; i++)
		if (h[i] && (i < 64 || i >= table_end) &&
		    (version == 1 || i < P_TAG || i >= P_LAST))
			return errf(err, errlen, "reserved header bytes"),
			       -EINVAL;
	if (version >= 2 && (rc = params_check(h, r, err, errlen)))
		return rc;
	for (uint32_t i = 0; i < count; i++) {
		const uint8_t *e = h + 64 + i * 24;
		uint32_t type = le32(e), flags = le32(e + 4);
		uint64_t off = le64(e + 8), len = le64(e + 16);

		if (type < R_ARGV || type > R_TREE || reg[type].present)
			return errf(err, errlen, "region %u: bad type", i),
			       -EINVAL;
		if (flags)
			return errf(err, errlen, "region %u: flags", i),
			       -EINVAL;
		if (off % SECTOR || off < prev_end)
			return errf(err, errlen, "region %u: offset", i),
			       -EINVAL;
		if (len > size || off > size - len)
			return errf(err, errlen, "region %u: past the end", i),
			       -EINVAL;
		reg[type] = (struct region){off, len, 1};
		prev_end = off + len;
	}
	if (!reg[R_MODULE].present || !reg[R_ARGV].present)
		return errf(err, errlen, "required region missing"), -EINVAL;
	if (!reg[R_ARGV].len)
		return errf(err, errlen, "argv empty"), -EINVAL;
	if (reg[R_ARGV].len > MAX_STRINGS_BYTES ||
	    (reg[R_ENV].present && reg[R_ENV].len > MAX_STRINGS_BYTES))
		return errf(err, errlen, "argv or env too large"), -E2BIG;
	if (reg[R_MODULE].len > UINT32_MAX)
		return errf(err, errlen, "module too large"), -E2BIG;
	if (reg[R_TREE].present && reg[R_TREE].len > MAX_TREE_BYTES)
		return errf(err, errlen, "tree too large"), -E2BIG;
	return 0;
}

/*
 * Load a NUL-terminated string region into RAM and index it: *out gets a
 * NULL-terminated vector, *count its length. env entries must be NAME=value.
 */
static int strings_load(const struct region *r, int env, char ***out,
			uint32_t *count, char *err, size_t errlen)
{
	char *buf, **v;
	uint32_t n = 0, i = 0;

	*out = NULL;
	*count = 0;
	if (!r->present || !r->len) {
		v = calloc(1, sizeof(*v));
		*out = v;
		return v ? 0 : -ENOMEM;
	}
	buf = malloc(r->len);
	if (!buf)
		return -ENOMEM;
	if (disk_read_bytes(r->off, r->len, (uint8_t *)buf)) {
		free(buf);
		return errf(err, errlen, "read error"), -EIO;
	}
	if (buf[r->len - 1] != 0) {
		free(buf);
		return errf(err, errlen, "%s not NUL-terminated",
			    env ? "env" : "argv"),
		       -EINVAL;
	}
	for (uint64_t k = 0; k < r->len; k++)
		n += buf[k] == 0;
	v = calloc(n + 1, sizeof(*v));
	if (!v) {
		free(buf);
		return -ENOMEM;
	}
	for (uint64_t k = 0; k < r->len; k += strlen(buf + k) + 1) {
		char *eq = strchr(buf + k, '=');

		if (env && (!eq || eq == buf + k)) {
			free(v);
			free(buf);
			return errf(err, errlen, "env entry is not NAME=value"),
			       -EINVAL;
		}
		v[i++] = buf + k;
	}
	*out = v;
	*count = n;
	return 0;
}

/* ---- the module's stdio --------------------------------------------- */

static const char RUNIO_VOL[] = "wasmbox_runio";

static ssize_t in_read(const struct uk_file *f __unused,
		       const struct iovec *iov, size_t iovcnt, size_t off,
		       long flags __unused)
{
	ssize_t total = 0;

	if (off)
		return -ESPIPE;
	for (size_t i = 0; i < iovcnt && stdin_pos < stdin_len; i++) {
		uint64_t left = stdin_len - stdin_pos;
		size_t k = iov[i].iov_len < left ? iov[i].iov_len : left;

		if (!k)
			continue;
		if (!iov[i].iov_base)
			return total ? total : -EFAULT;
		if (disk_read_bytes(stdin_off + stdin_pos, k, iov[i].iov_base))
			return total ? total : -EIO;
		stdin_pos += k;
		total += k;
	}
	return total;
}

/*
 * Output log. tail mirrors the sector holding out_pos (bytes before out_pos
 * valid, the rest zero); full sectors go out in bulk through the bounce
 * buffer. Each record is written with type 0, then its header's sector is
 * rewritten with the real type (io-format.md, torn writes): hsec keeps a copy
 * of that sector if it was flushed while the record was being written.
 */
static uint8_t tail[SECTOR];
static uint8_t hsec[SECTOR];
static __sector rec_hs; /* the current record's header sector */

static int out_flush(__sector s, const uint8_t *src)
{
	if (s == rec_hs && src != hsec)
		memcpy(hsec, src, SECTOR);
	memcpy(bounce, src, SECTOR);
	return blk_io(&dout, UK_BLKREQ_WRITE, s, 1, bounce);
}

static int out_emit(const uint8_t *p, size_t n)
{
	while (n) {
		size_t skip = out_pos % SECTOR;
		int rc;

		if (!skip && n >= SECTOR) {
			__sector s = out_pos / SECTOR, k = n / SECTOR;

			if (k > CHUNK_SECTORS)
				k = CHUNK_SECTORS;
			if (k > dout.max_req)
				k = dout.max_req;
			memcpy(bounce, p, k * SECTOR);
			if (rec_hs >= s && rec_hs < s + k)
				memcpy(hsec, bounce + (rec_hs - s) * SECTOR,
				       SECTOR);
			if ((rc = blk_io(&dout, UK_BLKREQ_WRITE, s, k, bounce)))
				return rc;
			out_pos += k * SECTOR;
			p += k * SECTOR;
			n -= k * SECTOR;
			continue;
		}
		{
			size_t k = SECTOR - skip < n ? SECTOR - skip : n;

			memcpy(tail + skip, p, k);
			out_pos += k;
			p += k;
			n -= k;
			if (out_pos % SECTOR == 0) {
				if ((rc =
					 out_flush(out_pos / SECTOR - 1, tail)))
					return rc;
				memset(tail, 0, SECTOR);
			}
		}
	}
	return 0;
}

/* Append one record of len bytes (taken from iov) with the given type. */
static int out_record_raw(uint64_t start, uint8_t type, uint8_t flags,
			  const struct iovec *iov, size_t iovcnt, size_t len);

/*
 * Append one record. On an I/O error, roll back to the record's start (its
 * type byte was never written, so the log still ends there), and drop all
 * further stream output: the status record can still follow.
 */
static int out_record(uint8_t type, uint8_t flags, const struct iovec *iov,
		      size_t iovcnt, size_t len)
{
	uint64_t start = out_pos;
	int rc = out_record_raw(start, type, flags, iov, iovcnt, len);

	if (rc) {
		out_dropped = 1;
		out_pos = start;
		memset(tail, 0, SECTOR);
		if (start % SECTOR && blk_io(&dout, UK_BLKREQ_READ,
					     start / SECTOR, 1, bounce) == 0)
			memcpy(tail, bounce, start % SECTOR);
	}
	return rc;
}

static int out_record_raw(uint64_t start, uint8_t type, uint8_t flags,
			  const struct iovec *iov, size_t iovcnt, size_t len)
{
	uint8_t hdr[REC_HDR] = {0, flags, 0, 0};
	int rc;

	rec_hs = start / SECTOR;
	put32(hdr + 4, len);
	if ((rc = out_emit(hdr, REC_HDR)))
		return rc;
	for (size_t i = 0; i < iovcnt && len; i++) {
		size_t k = iov[i].iov_len < len ? iov[i].iov_len : len;

		if ((rc = out_emit(iov[i].iov_base, k)))
			return rc;
		len -= k;
	}
	if (out_pos % SECTOR &&
	    (rc = out_flush(out_pos / SECTOR, tail))) /* the partial tail */
		return rc;
	/* Only now the type byte. */
	if (rec_hs == out_pos / SECTOR && out_pos % SECTOR) {
		tail[start % SECTOR] = type;
		return out_flush(rec_hs, tail);
	}
	hsec[start % SECTOR] = type;
	return out_flush(rec_hs, hsec);
}

static ssize_t out_write(const struct uk_file *f, const struct iovec *iov,
			 size_t iovcnt, size_t off, long flags __unused)
{
	uint8_t type = (uint8_t)(uintptr_t)f->node;
	uint64_t cap = dout.size - STATUS_RESERVE < out_cap
			   ? dout.size - STATUS_RESERVE
			   : out_cap;
	size_t total = 0, keep;

	if (off)
		return -ESPIPE;
	/* At most MAX_RECORD per call: the record length is a u32 (a write of
	 * more is short, and the caller writes the rest). */
	for (size_t i = 0; i < iovcnt && total < MAX_RECORD; i++) {
		if (!iov[i].iov_base && iov[i].iov_len)
			return -EFAULT;
		total += iov[i].iov_len < MAX_RECORD - total
			     ? iov[i].iov_len
			     : MAX_RECORD - total;
	}
	if (out_over && stop_inst) /* again: nothing may clear it */
		wasm_runtime_set_exception(stop_inst, RUNIO_OUTPUT_LIMIT);
	if (!total || out_dropped || status_done)
		return total;
	/* Room for a header and at least one byte before the cap? */
	keep = total;
	if (out_pos + REC_HDR + keep > cap) {
		/* Over the cap (#41): keep what fits, then stop the module.
		 * The exception set here ends it as soon as this host call
		 * returns (the interpreter checks after every native call). */
		out_dropped = 1;
		out_over = 1;
		if (stop_inst)
			wasm_runtime_set_exception(stop_inst,
						   RUNIO_OUTPUT_LIMIT);
		keep = out_pos + REC_HDR < cap ? cap - out_pos - REC_HDR : 0;
		if (keep && out_record(type, 0, iov, iovcnt, keep))
			return -EIO;
		return total;
	}
	if (out_record(type, 0, iov, iovcnt, keep))
		return -EIO;
	return total;
}

static int stdio_getstat(const struct uk_file *f __unused,
			 unsigned int mask __unused, struct uk_statx *arg)
{
	arg->stx_mask = UK_STATX_TYPE | UK_STATX_MODE | UK_STATX_NLINK |
			UK_STATX_INO | UK_STATX_SIZE;
	arg->stx_mode = S_IFIFO | 0600;
	arg->stx_nlink = 1;
	arg->stx_ino = 1;
	arg->stx_size = 0;
	arg->stx_blksize = SECTOR;
	return 0;
}

static const struct uk_file_ops in_ops = {
    .read = in_read,
    .write = uk_file_nop_write,
    .mem = uk_file_nop_mem,
    .getstat = stdio_getstat,
    .setstat = uk_file_nop_setstat,
    .ctl = uk_file_nop_ctl,
};

static const struct uk_file_ops out_ops = {
    .read = uk_file_nop_read,
    .write = out_write,
    .mem = uk_file_nop_mem,
    .getstat = stdio_getstat,
    .setstat = uk_file_nop_setstat,
    .ctl = uk_file_nop_ctl,
};

static uk_file_refcnt in_ref = UK_FILE_REFCNT_INITIALIZER(in_ref);
static uk_file_refcnt out_ref = UK_FILE_REFCNT_INITIALIZER(out_ref);
static uk_file_refcnt err_ref = UK_FILE_REFCNT_INITIALIZER(err_ref);
static struct uk_file_state in_state =
    UK_FILE_STATE_EVENTS_INITIALIZER(in_state, UKFD_POLLIN);
static struct uk_file_state out_state =
    UK_FILE_STATE_EVENTS_INITIALIZER(out_state, UKFD_POLLOUT);
static struct uk_file_state err_state =
    UK_FILE_STATE_EVENTS_INITIALIZER(err_state, UKFD_POLLOUT);

static const struct uk_file in_file = {
    .vol = RUNIO_VOL,
    .node = NULL,
    .ops = &in_ops,
    .refcnt = &in_ref,
    .state = &in_state,
    ._release = uk_file_static_release,
};
static const struct uk_file out_file = {
    .vol = RUNIO_VOL,
    .node = (void *)(uintptr_t)REC_STDOUT,
    .ops = &out_ops,
    .refcnt = &out_ref,
    .state = &out_state,
    ._release = uk_file_static_release,
};
static const struct uk_file err_file = {
    .vol = RUNIO_VOL,
    .node = (void *)(uintptr_t)REC_STDERR,
    .ops = &out_ops,
    .refcnt = &err_ref,
    .state = &err_state,
    ._release = uk_file_static_release,
};

/* ---- entry points ---------------------------------------------------- */

int runio_init(struct runio *r, char *err, size_t errlen)
{
	struct region reg[R_TREE + 1] = {0};
	uint8_t *hdr;
	int rc;

	memset(r, 0, sizeof(*r));
	r->fd_in = r->fd_out = r->fd_err = -1;
	err[0] = 0;
	if (uk_blkdev_count() == 0)
		return 1;
	bounce =
	    uk_memalign(uk_alloc_get_default(), 4096, CHUNK_SECTORS * SECTOR);
	if (!bounce)
		return errf(err, errlen, "out of memory"), -ENOMEM;
	if ((rc = disks_find(err, errlen)))
		return rc;
	hdr = malloc(SECTOR);
	if (!hdr)
		return errf(err, errlen, "out of memory"), -ENOMEM;
	if ((rc = blk_read(&din, 0, 1, hdr)) ||
	    (rc = header_check(hdr, reg, r, err, errlen))) {
		if (!err[0])
			errf(err, errlen, "cannot read the input header");
		free(hdr);
		return rc < 0 ? rc : -EIO;
	}
	free(hdr);
	if ((rc = strings_load(&reg[R_ARGV], 0, &r->argv, &r->argc, err,
			       errlen)) ||
	    (rc = strings_load(&reg[R_ENV], 1, &r->envp, &r->envc, err,
			       errlen))) {
		if (!err[0])
			errf(err, errlen, "out of memory for argv/env");
		return rc;
	}
	r->module_size = (uint32_t)reg[R_MODULE].len;
	r->module = malloc(r->module_size ? r->module_size : 1);
	if (!r->module)
		return errf(err, errlen, "module does not fit in RAM"), -ENOMEM;
	if (disk_read_bytes(reg[R_MODULE].off, reg[R_MODULE].len, r->module))
		return errf(err, errlen, "cannot read the module"), -EIO;
	if (reg[R_TREE].present) {
		r->tree_size = reg[R_TREE].len;
		r->tree = malloc(r->tree_size ? r->tree_size : 1);
		if (!r->tree)
			return errf(err, errlen, "tree does not fit in RAM"),
			       -ENOMEM;
		if (disk_read_bytes(reg[R_TREE].off, reg[R_TREE].len, r->tree))
			return errf(err, errlen, "cannot read the tree"), -EIO;
	}
	if (reg[R_STDIN].present) {
		stdin_off = reg[R_STDIN].off;
		stdin_len = reg[R_STDIN].len;
	}
	r->fd_in = uk_fdtab_open(&in_file, O_RDONLY | UKFD_O_NOSEEK);
	r->fd_out = uk_fdtab_open(&out_file, O_WRONLY | UKFD_O_NOSEEK);
	r->fd_err = uk_fdtab_open(&err_file, O_WRONLY | UKFD_O_NOSEEK);
	if (r->fd_in < 0 || r->fd_out < 0 || r->fd_err < 0)
		return errf(err, errlen, "cannot open stdio"), -EMFILE;
	return 0;
}

void runio_set_out_cap(uint64_t cap) { out_cap = cap; }

int runio_output_over(void) { return out_over; }

void runio_stop_on_overflow(void *inst) { stop_inst = inst; }

int runio_tree(uint8_t flags, const void *p, size_t n)
{
	struct iovec iov = {(void *)p, n};

	if (!out_found || status_done || !n || n > MAX_RECORD)
		return -EIO;
	if (out_pos + REC_HDR + n > dout.size - STATUS_RESERVE)
		return -ENOSPC;
	return out_record(REC_TREE, flags, &iov, 1, n) ? -EIO : 0;
}

void runio_status(int kind, uint32_t code)
{
	uint8_t payload[8];
	struct iovec iov = {payload, sizeof(payload)};

	if (!out_found || status_done)
		return;
	status_done = 1;
	put32(payload, code);
	put32(payload + 4, (uint32_t)kind);
	/* The reserve guarantees room: out_pos <= cap = size - 16. */
	out_record(REC_STATUS, out_dropped ? STATUS_TRUNCATED : 0, &iov, 1,
		   sizeof(payload));
}
