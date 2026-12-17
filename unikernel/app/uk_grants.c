/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Directory grants (ADR 0007 section 2, #42): the tree region of the input
 * disk holds one newc CPIO archive per granted directory (io-format.md).
 * The guest checks the whole region before it extracts anything: archives
 * are the host's, built from directories the caller chose, but nothing in
 * them is trusted. Each grant gets its own ramfs at /grants/N; a read-only
 * grant's mount is then flagged MNT_RDONLY, as mount() would flag it.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include <uk/assert.h> /* uk/cpio.h uses UK_ASSERT without it */
#include <uk/cpio.h>
#include <vfscore/dentry.h>
#include <vfscore/file.h>
#include <vfscore/mount.h>
#include <vfscore/vnode.h>

#include "uk_grants.h"
#include "uk_runio.h"

#define ENTRY_BYTES 16
#define HDR_BYTES 110 /* newc: "070701" and 13 eight-digit hex fields */

static uint32_t le32(const uint8_t *p)
{
	return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t le64(const uint8_t *p)
{
	return le32(p) | (uint64_t)le32(p + 4) << 32;
}

static int fail(char *err, size_t errlen, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(err, errlen, fmt, ap);
	va_end(ap);
	return -EINVAL;
}

/* A guest path: absolute, normalised, printable ASCII without ':' (the
 * preopen map's delimiter is "::"), at most GRANT_PATH_MAX bytes. */
static int path_ok(const uint8_t *p, uint32_t n)
{
	uint32_t i;

	if (n < 1 || n > GRANT_PATH_MAX || p[0] != '/')
		return 0;
	if (n > 1 && p[n - 1] == '/')
		return 0;
	for (i = 0; i < n; i++) {
		if (p[i] < 0x21 || p[i] > 0x7e || p[i] == ':')
			return 0;
		if (p[i] == '/' && i + 1 < n) {
			const uint8_t *c = p + i + 1;
			uint32_t left = n - i - 1;

			if (c[0] == '/')
				return 0;
			if (c[0] == '.' && (left == 1 || c[1] == '/'))
				return 0;
			if (c[0] == '.' && c[1] == '.' &&
			    (left == 2 || c[2] == '/'))
				return 0;
		}
	}
	return 1;
}

/* a is b, or under it. */
static int nests(const char *a, const char *b)
{
	size_t n = strlen(b);

	if (!strcmp(b, "/"))
		return 1;
	return !strncmp(a, b, n) && (a[n] == 0 || a[n] == '/');
}

static int hex8(const uint8_t *p, uint32_t *v)
{
	uint32_t x = 0;
	int i;

	for (i = 0; i < 8; i++) {
		uint8_t c = p[i];

		x <<= 4;
		if (c >= '0' && c <= '9')
			x |= c - '0';
		else if (c >= 'A' && c <= 'F')
			x |= c - 'A' + 10;
		else if (c >= 'a' && c <= 'f')
			x |= c - 'a' + 10;
		else
			return -1;
	}
	*v = x;
	return 0;
}

/* An archive name: relative, no empty, "." or ".." component. */
static int name_ok(const char *s, uint32_t n)
{
	uint32_t i, start = 0;

	if (n < 1 || s[0] == '/')
		return 0;
	for (i = 0; i <= n; i++) {
		if (i == n || s[i] == '/') {
			uint32_t len = i - start;

			if (len == 0 || (len == 1 && s[start] == '.') ||
			    (len == 2 && s[start] == '.' &&
			     s[start + 1] == '.'))
				return 0;
			start = i + 1;
		}
	}
	return 1;
}

static uint64_t up4(uint64_t n) { return (n + 3) & ~(uint64_t)3; }

/* One archive: regular files and directories only, nlink 1, within bounds,
 * ending with the trailer exactly at its end. */
static int archive_check(const uint8_t *a, uint64_t len, uint32_t g, char *err,
			 size_t errlen)
{
	uint64_t pos = 0;
	uint32_t f[13];

	for (;;) {
		const char *name;
		uint32_t i, namesize, filesize, mode, type;

		if (len - pos < HDR_BYTES || memcmp(a + pos, "070701", 6))
			return fail(err, errlen, "grant %u: bad header at %llu",
				    g, (unsigned long long)pos);
		for (i = 0; i < 13; i++)
			if (hex8(a + pos + 6 + 8 * i, &f[i]))
				return fail(err, errlen,
					    "grant %u: bad header at %llu", g,
					    (unsigned long long)pos);
		mode = f[1];
		filesize = f[6];
		namesize = f[11];
		if (namesize < 2 || namesize > len - pos - HDR_BYTES)
			return fail(err, errlen, "grant %u: bad name size", g);
		name = (const char *)a + pos + HDR_BYTES;
		if (name[namesize - 1] || memchr(name, 0, namesize - 1))
			return fail(err, errlen, "grant %u: bad name", g);
		pos = up4(pos + HDR_BYTES + namesize);
		if (!strcmp(name, "TRAILER!!!"))
			return mode || filesize || pos != len
				   ? fail(err, errlen,
					  "grant %u: data after the trailer", g)
				   : 0;
		if (!name_ok(name, namesize - 1))
			return fail(err, errlen,
				    "grant %u: bad path in archive", g);
		type = mode & 0170000;
		if (type != 0100000 && type != 0040000)
			return fail(err, errlen,
				    "grant %u: not a file or directory", g);
		if (mode & ~(0170000 | 0777))
			return fail(err, errlen, "grant %u: bad mode", g);
		if (f[4] != 1)
			return fail(err, errlen, "grant %u: a hard link", g);
		if (type == 0040000 && filesize)
			return fail(err, errlen, "grant %u: directory data", g);
		if (pos > len || filesize > len - pos)
			return fail(err, errlen, "grant %u: past the end", g);
		pos = up4(pos + filesize);
		if (pos > len)
			return fail(err, errlen, "grant %u: past the end", g);
	}
}

int grants_check(const uint8_t *t, uint64_t len, struct grant *out,
		 uint32_t *count, char *err, size_t errlen)
{
	uint64_t paths = 0, arcs = 0, pos;
	uint32_t n, i, j;

	if (len < 8)
		return fail(err, errlen, "tree too short");
	n = le32(t);
	if (n < 1 || n > GRANTS_MAX || le32(t + 4))
		return fail(err, errlen, "tree: grant count %u", n);
	if (len < 8 + (uint64_t)n * ENTRY_BYTES)
		return fail(err, errlen, "tree too short");
	for (i = 0; i < n; i++) {
		const uint8_t *e = t + 8 + i * ENTRY_BYTES;

		out[i].flags = le32(e);
		out[i].path_len = le32(e + 4);
		out[i].archive_len = le64(e + 8);
		if (out[i].flags & ~GRANT_RW)
			return fail(err, errlen, "grant %u: flags", i);
		if (out[i].path_len < 1 || out[i].path_len > GRANT_PATH_MAX)
			return fail(err, errlen, "grant %u: path length", i);
		if (out[i].archive_len % 4 || out[i].archive_len > len)
			return fail(err, errlen, "grant %u: archive length", i);
		paths += out[i].path_len;
		arcs += out[i].archive_len;
	}
	pos = 8 + (uint64_t)n * ENTRY_BYTES;
	if (pos + ((paths + 7) & ~(uint64_t)7) + arcs != len)
		return fail(err, errlen, "tree: lengths don't add up");
	for (i = 0; i < n; i++) {
		if (!path_ok(t + pos, out[i].path_len))
			return fail(err, errlen, "grant %u: bad guest path", i);
		memcpy(out[i].path, t + pos, out[i].path_len);
		out[i].path[out[i].path_len] = 0;
		pos += out[i].path_len;
	}
	for (; pos % 8; pos++)
		if (t[pos])
			return fail(err, errlen, "tree: padding");
	for (i = 0; i < n; i++)
		for (j = 0; j < n; j++)
			if (i != j && nests(out[i].path, out[j].path))
				return fail(err, errlen,
					    "grants %u and %u: paths nest", i,
					    j);
	for (i = 0; i < n; i++) {
		out[i].archive = t + pos;
		if (archive_check(out[i].archive, out[i].archive_len, i, err,
				  errlen))
			return -EINVAL;
		pos += out[i].archive_len;
	}
	*count = n;
	return 0;
}

/*
 * vfscore can't remount: flag the grant's mount as mount() flags one mounted
 * MNT_RDONLY (vn_access then refuses writes with EROFS), and clear its root
 * vnode's write bits. The mount is found through an fd on its root (the
 * dentry must be that mount's root), not by matching paths.
 */
static int make_readonly(const char *mnt)
{
	struct vfscore_file *fp;
	struct mount *mp;
	int fd, rc = -1;

	fd = open(mnt, O_RDONLY | O_DIRECTORY);
	if (fd < 0)
		return -1;
	fp = vfscore_get_file(fd);
	if (fp) {
		mp = fp->f_dentry ? fp->f_dentry->d_mount : NULL;
		if (mp && mp->m_root == fp->f_dentry &&
		    (fp->f_dentry->d_vnode->v_flags & VROOT) &&
		    !strcmp(mp->m_path, mnt)) {
			mp->m_flags |= MNT_RDONLY;
			fp->f_dentry->d_vnode->v_mode &=
			    ~(S_IWUSR | S_IWGRP | S_IWOTH);
			rc = 0;
		}
		vfscore_put_file(fp);
	}
	close(fd);
	return rc;
}

int grants_mount(struct grant *g, uint32_t count, char *err, size_t errlen)
{
	uint32_t i;

	if (mkdir(GRANTS_ROOT, 0755) && errno != EEXIST)
		return fail(err, errlen, "mkdir %s: %d", GRANTS_ROOT, errno);
	for (i = 0; i < count; i++) {
		enum ukcpio_error rc;

		snprintf(g[i].mnt, sizeof(g[i].mnt), GRANTS_ROOT "/%u", i);
		if (mkdir(g[i].mnt, 0755))
			return fail(err, errlen, "grant %u: mkdir: %d", i,
				    errno);
		if (mount("", g[i].mnt, "ramfs", 0, NULL))
			return fail(err, errlen, "grant %u: mount: %d", i,
				    errno);
		rc = ukcpio_extract(g[i].mnt, g[i].archive,
				    (size_t)g[i].archive_len);
		if (rc != UKCPIO_SUCCESS)
			return fail(err, errlen, "grant %u: extract: %d", i,
				    (int)rc);
		snprintf(g[i].map, sizeof(g[i].map), "%s::%s", g[i].path,
			 g[i].mnt);
		if (g[i].flags & GRANT_RW)
			continue;
		if (make_readonly(g[i].mnt))
			return fail(err, errlen, "grant %u: read-only: failed",
				    i);
	}
	for (i = 0; i < count; i++)
		g[i].archive = NULL; /* the tree buffer may go */
	return 0;
}

/*
 * Copy-out (ADR 0007 section 3). Two passes over each :rw grant: the first
 * counts the archive's bytes, the second writes them, through a static
 * buffer: the module may have left the heap full. The module has ended, so
 * nothing changes between the passes; the second checks anyway.
 */
#define CO_CHUNK (256 * 1024)
#define CO_DEPTH 64	 /* directory levels below the grant */
#define CO_ENTRIES 16384 /* as the host's MAX_GRANT_ENTRIES */
#define CO_SKIP 0x80	 /* record flag: this grant isn't copied out */

static uint8_t co_buf[CO_CHUNK];

struct co {
	int write;     /* second pass */
	uint8_t idx;   /* the grant's index: the records' flags */
	uint64_t size; /* archive bytes so far */
	uint32_t entries;
	size_t fill;	 /* co_buf bytes not yet written */
	size_t root_len; /* "/grants/N" */
	int err;	 /* first error, a positive errno */
	char path[PATH_MAX];
};

static void co_flush(struct co *c)
{
	int rc;

	if (c->write && c->fill && !c->err &&
	    (rc = runio_tree(c->idx, co_buf, c->fill)))
		c->err = -rc;
	c->fill = 0;
}

static void co_put(struct co *c, const void *p, size_t n)
{
	const uint8_t *s = p;

	c->size += n;
	while (c->write && n && !c->err) {
		size_t k = CO_CHUNK - c->fill < n ? CO_CHUNK - c->fill : n;

		memcpy(co_buf + c->fill, s, k);
		c->fill += k;
		s += k;
		n -= k;
		if (c->fill == CO_CHUNK)
			co_flush(c);
	}
}

static void co_pad(struct co *c)
{
	static const uint8_t zero[4];

	co_put(c, zero, (4 - c->size % 4) % 4);
}

static void co_header(struct co *c, const char *name, uint32_t mode,
		      uint64_t filesize)
{
	char h[111];
	size_t nl = strlen(name) + 1;

	snprintf(h, sizeof(h),
		 "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		 0u, (unsigned)mode, 0u, 0u, 1u, 0u, (unsigned)filesize, 0u, 0u,
		 0u, 0u, (unsigned)nl, 0u);
	co_put(c, h, 110);
	co_put(c, name, nl);
	co_pad(c);
}

/* A regular file's data: st_size bytes, which the second pass checks. */
static void co_file(struct co *c, uint64_t size)
{
	uint64_t got = 0;
	int fd;

	if (!c->write) {
		c->size += size;
		co_pad(c);
		return;
	}
	if ((fd = open(c->path, O_RDONLY)) < 0) {
		c->err = errno;
		return;
	}
	while (!c->err) {
		ssize_t k;

		if (c->fill == CO_CHUNK)
			co_flush(c);
		k = read(fd, co_buf + c->fill, CO_CHUNK - c->fill);
		if (k < 0) {
			c->err = errno;
			break;
		}
		if (!k)
			break;
		c->fill += (size_t)k;
		c->size += (uint64_t)k;
		got += (uint64_t)k;
	}
	close(fd);
	if (!c->err && got != size)
		c->err = EIO; /* changed between the passes */
	co_pad(c);
}

static void co_walk(struct co *c, int depth)
{
	size_t len = strlen(c->path);
	struct dirent *de;
	DIR *d;

	if (depth > CO_DEPTH) {
		c->err = ELOOP;
		return;
	}
	if (!(d = opendir(c->path))) {
		c->err = errno;
		return;
	}
	while (!c->err && (de = readdir(d))) {
		struct stat st;

		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		if (len + 1 + strlen(de->d_name) >= sizeof(c->path)) {
			c->err = ENAMETOOLONG;
			break;
		}
		c->path[len] = '/';
		strcpy(c->path + len + 1, de->d_name);
		if (lstat(c->path, &st)) {
			c->err = errno;
		} else if (++c->entries > CO_ENTRIES) {
			c->err = E2BIG;
		} else if (S_ISDIR(st.st_mode)) {
			co_header(c, c->path + c->root_len + 1, 040755, 0);
			co_walk(c, depth + 1);
		} else if (!S_ISREG(st.st_mode)) {
			/* Symlinks, devices: the kernel has no symlinkat or
			 * mknod (test_grants pins path_symlink's ENOSYS). */
			c->err = EINVAL;
		} else if ((uint64_t)st.st_size > 0xffffffffu) {
			c->err = EFBIG; /* newc sizes are 32-bit */
		} else {
			co_header(c, c->path + c->root_len + 1,
				  st.st_mode & 0111 ? 0100755 : 0100644,
				  (uint64_t)st.st_size);
			co_file(c, (uint64_t)st.st_size);
		}
		c->path[len] = '\0';
	}
	closedir(d);
}

static void co_pass(struct co *c)
{
	co_walk(c, 0);
	co_header(c, "TRAILER!!!", 0, 0);
	co_flush(c);
}

static void co_skip(uint32_t i, uint32_t reason, uint32_t e, uint64_t size,
		    const char *pfx)
{
	uint8_t p[16];

	for (int k = 0; k < 4; k++) {
		p[k] = (uint8_t)(reason >> (8 * k));
		p[4 + k] = (uint8_t)(e >> (8 * k));
	}
	for (int k = 0; k < 8; k++)
		p[8 + k] = (uint8_t)(size >> (8 * k));
	fprintf(stderr, "%s: --dir grant %u: not copied out: %s %u, %llu B\n",
		pfx, i, reason == COPY_OUT_OVER ? "over the budget" : "errno",
		reason == COPY_OUT_OVER ? 0 : e, (unsigned long long)size);
	runio_tree((uint8_t)(i | CO_SKIP), p, sizeof(p));
}

void grants_copy_out(const struct grant *g, uint32_t count, uint64_t budget,
		     const char *pfx)
{
	static struct co c;
	uint32_t i;

	for (i = 0; i < count; i++) {
		uint64_t need;

		if (!(g[i].flags & GRANT_RW))
			continue;
		memset(&c, 0, sizeof(c));
		c.idx = (uint8_t)i;
		c.root_len = strlen(g[i].mnt);
		memcpy(c.path, g[i].mnt, c.root_len + 1);
		co_pass(&c);
		if (c.err) {
			co_skip(i, COPY_OUT_ERROR, (uint32_t)c.err, 0, pfx);
			continue;
		}
		if ((need = c.size) > budget) {
			co_skip(i, COPY_OUT_OVER, 0, need, pfx);
			continue;
		}
		memset(&c, 0, sizeof(c));
		c.write = 1;
		c.idx = (uint8_t)i;
		c.root_len = strlen(g[i].mnt);
		memcpy(c.path, g[i].mnt, c.root_len + 1);
		co_pass(&c);
		if (!c.err && c.size != need)
			c.err = EIO;
		/* What it wrote counts, even when it failed (the host sized
		 * the disk for the budget). */
		budget -= c.size < budget ? c.size : budget;
		if (c.err)
			co_skip(i, COPY_OUT_ERROR, (uint32_t)c.err, c.size,
				pfx);
	}
}
