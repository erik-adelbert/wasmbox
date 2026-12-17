/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Directory grants (ADR 0007 section 2, #42): the tree region of the input
 * disk holds one newc CPIO archive per granted directory (io-format.md).
 * The guest checks the whole region before it extracts anything: archives
 * are the host's, built from directories the caller chose, but nothing in
 * them is trusted. Each grant gets its own ramfs at /grants/N; a read-only
 * grant's mount is then flagged MNT_RDONLY, as mount() would flag it.
 */
#include <errno.h>
#include <fcntl.h>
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
		if (out[i].flags & GRANT_RW)
			return fail(err, errlen,
				    "grant %u: read-write grants come with "
				    "ADR 0007 step 3",
				    i);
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
