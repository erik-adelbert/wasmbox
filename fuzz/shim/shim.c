// SPDX-License-Identifier: Apache-2.0
/*
 * fz_uk.h's implementation: Unikraft's block devices, descriptors and
 * allocators, and the guest's root directory, for the parsers' fuzz targets
 * (fuzz/README.md).
 */
#include <stdarg.h>

#include "fz_uk.h"
#include "wasm_export.h"

void fz_die(const char *why)
{
	fprintf(stderr, "fuzz: %s\n", why);
	abort();
}

void fz_pr(const char *fmt, ...)
{
	char buf[256];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
}

/* ---- allocators ------------------------------------------------------- */

struct uk_alloc {
	int unused;
};
static struct uk_alloc the_alloc;

struct uk_alloc *uk_alloc_get_default(void) { return &the_alloc; }

void *uk_malloc(struct uk_alloc *a __unused, size_t size)
{
	return malloc(size);
}

void *uk_memalign(struct uk_alloc *a __unused, size_t align, size_t size)
{
	void *p = NULL;

	return posix_memalign(&p, align, size) ? NULL : p;
}

void uk_free(struct uk_alloc *a __unused, void *p) { free(p); }

ssize_t uk_alloc_maxalloc(struct uk_alloc *a __unused) { return 1 << 20; }

struct uk_allocregion {
	size_t len, used;
};

struct uk_allocregion *uk_allocregion_init(void *base, size_t len)
{
	struct uk_allocregion *ar = base;

	if (len < sizeof(*ar))
		return NULL;
	ar->len = len;
	ar->used = sizeof(*ar);
	return ar;
}

void *uk_allocregion_bump(struct uk_allocregion *ar, size_t size)
{
	void *p = (uint8_t *)ar + ar->used;

	size = ALIGN_UP(size, (size_t)16);
	if (size > ar->len - ar->used)
		return NULL;
	ar->used += size;
	return p;
}

/* ---- block devices ----------------------------------------------------- */

static struct uk_blkdev devs[2];
static unsigned int ndevs;

void fz_disks(uint8_t *in, size_t in_sectors, uint8_t *out, size_t out_sectors)
{
	memset(devs, 0, sizeof(devs));
	/* Requests of at most 8 or 128 sectors: the guest's bounce buffer
	 * holds 64, so both of its chunking paths run. */
	devs[0].cap = (struct uk_blkdev_cap){out_sectors, 512, 128, O_RDWR};
	devs[0].data = out;
	devs[1].cap = (struct uk_blkdev_cap){
	    in_sectors, 512, in_sectors % 2 ? 8 : 128, O_RDONLY};
	devs[1].data = in;
	ndevs = 2;
}

unsigned int uk_blkdev_count(void) { return ndevs; }

struct uk_blkdev *uk_blkdev_get(unsigned int i)
{
	return i < ndevs ? &devs[i] : NULL;
}

int uk_blkdev_configure(struct uk_blkdev *dev __unused,
			const struct uk_blkdev_conf *conf)
{
	return conf->nb_queues == 1 ? 0 : -EINVAL;
}

int uk_blkdev_queue_get_info(struct uk_blkdev *dev __unused, uint16_t q,
			     struct uk_blkdev_queue_info *qi)
{
	qi->nb_max = 128;
	return q ? -EINVAL : 0;
}

int uk_blkdev_queue_configure(struct uk_blkdev *dev __unused, uint16_t q,
			      uint16_t n __unused,
			      const struct uk_blkdev_queue_conf *qc)
{
	return q || !qc->a ? -EINVAL : 0;
}

int uk_blkdev_start(struct uk_blkdev *dev)
{
	dev->started = 1;
	return 0;
}

const struct uk_blkdev_cap *uk_blkdev_capabilities(struct uk_blkdev *dev)
{
	return &dev->cap;
}

void uk_blkreq_init(struct uk_blkreq *req, enum uk_blkreq_op op, __sector s,
		    __sector n, void *buf, void *cb __unused,
		    void *cookie __unused)
{
	*req = (struct uk_blkreq){op, s, n, buf, 0, 0};
}

/* A request outside the device, larger than it takes, or a write to the
 * read-only disk: the guest must never send one. */
int uk_blkdev_queue_submit_one(struct uk_blkdev *dev, uint16_t q,
			       struct uk_blkreq *req)
{
	size_t n = req->nb_sectors * 512;

	if (!dev->started || q)
		fz_die("a request to a device that isn't set up");
	if (!req->nb_sectors ||
	    req->nb_sectors > dev->cap.max_sectors_per_req ||
	    req->start_sector > dev->cap.sectors ||
	    req->nb_sectors > dev->cap.sectors - req->start_sector)
		fz_die("a block request out of the device's range");
	if (req->operation == UK_BLKREQ_WRITE) {
		if (dev->cap.mode == O_RDONLY)
			fz_die("a write to the input disk");
		memcpy(dev->data + req->start_sector * 512, req->aio_buf, n);
	} else {
		memcpy(req->aio_buf, dev->data + req->start_sector * 512, n);
	}
	req->done = 1;
	return 1;
}

int uk_blkdev_status_successful(int status) { return status > 0; }

int uk_blkreq_is_done(const struct uk_blkreq *req) { return req->done; }

int uk_blkdev_queue_finish_reqs(struct uk_blkdev *dev __unused,
				uint16_t q __unused)
{
	return 0;
}

/* ---- descriptors ------------------------------------------------------- */

static const struct uk_file *files[8];
static unsigned int nfiles;

int uk_fdtab_open(const struct uk_file *f, unsigned int flags __unused)
{
	if (nfiles == sizeof(files) / sizeof(files[0]))
		return -EMFILE;
	files[nfiles] = f;
	return 3 + (int)nfiles++;
}

const struct uk_file *fz_file(int fd)
{
	return fd >= 3 && (unsigned int)fd - 3 < nfiles ? files[fd - 3] : NULL;
}

void fz_files_reset(void) { nfiles = 0; }

void uk_file_static_release(const struct uk_file *f __unused, int what __unused)
{
}

ssize_t uk_file_nop_read(const struct uk_file *f __unused,
			 const struct iovec *iov __unused,
			 size_t iovcnt __unused, size_t off __unused,
			 long flags __unused)
{
	return -ENOSYS;
}

ssize_t uk_file_nop_write(const struct uk_file *f __unused,
			  const struct iovec *iov __unused,
			  size_t iovcnt __unused, size_t off __unused,
			  long flags __unused)
{
	return -ENOSYS;
}

/* ---- the guest's root -------------------------------------------------- */

static char root[64];
static unsigned int links;
/* The guest path behind each descriptor fz_open gave, for vfscore_get_file. */
#define FDS 64
static char fd_path[FDS][PATH_MAX];

/* The host path of a guest path, in a static buffer. */
static const char *host(const char *path)
{
	static char buf[PATH_MAX + sizeof(root)];
	const char *c;

	if (strncmp(path, "/grants", 7) || (path[7] && path[7] != '/'))
		fz_die("a path outside /grants");
	for (c = path; (c = strstr(c, "/..")); c += 3)
		if (!c[3] || c[3] == '/')
			fz_die("a path with a .. component");
	if (strlen(path) >= PATH_MAX)
		fz_die("a path of PATH_MAX or more");
	snprintf(buf, sizeof(buf), "%s%s", root, path);
	return buf;
}

/* Empty the directory behind fd (which this closes). By descriptor: the
 * extractor's renames can leave paths longer than PATH_MAX. */
static void rm_under(int fd)
{
	struct dirent *de;
	DIR *d;

	if (fd < 0 || fchmod(fd, 0700) || !(d = fdopendir(fd)))
		fz_die("cannot empty the root");
	while ((de = readdir(d))) {
		struct stat st;

		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		if (fstatat(fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW))
			fz_die("cannot empty the root");
		if (S_ISDIR(st.st_mode)) {
			fchmodat(fd, de->d_name, 0700, 0);
			rm_under(openat(fd, de->d_name,
					O_RDONLY | O_DIRECTORY | O_NOFOLLOW));
			if (unlinkat(fd, de->d_name, AT_REMOVEDIR))
				fz_die("cannot empty the root");
		} else if (unlinkat(fd, de->d_name, 0)) {
			fz_die("cannot empty the root");
		}
	}
	closedir(d);
}

static void root_remove(void)
{
	rm_under(open(root, O_RDONLY | O_DIRECTORY));
	rmdir(root);
}

void fz_root_reset(void)
{
	if (!root[0]) {
		const char *tmp = getenv("TMPDIR");

		snprintf(root, sizeof(root), "%s/wbfz.XXXXXX",
			 tmp ? tmp : "/tmp");
		if (!mkdtemp(root))
			fz_die("cannot make the root");
		atexit(root_remove);
	}
	rm_under(open(root, O_RDONLY | O_DIRECTORY));
	links = 0;
}

unsigned int fz_links(void) { return links; }

int fz_mkdir(const char *path, mode_t mode)
{
	return mkdir(host(path), mode | 0700);
}

int fz_mount(const char *src __unused, const char *path, const char *fs,
	     unsigned long flags __unused, const void *data __unused)
{
	struct stat st;

	if (strcmp(fs, "ramfs") || stat(host(path), &st) ||
	    !S_ISDIR(st.st_mode))
		fz_die("a mount that isn't a ramfs on a directory");
	return 0;
}

int fz_open(const char *path, int flags, ...)
{
	mode_t mode = 0;
	va_list ap;
	int fd;

	va_start(ap, flags);
	if (flags & O_CREAT)
		mode = va_arg(ap, mode_t);
	va_end(ap);
	fd = open(host(path), flags | O_NOFOLLOW, mode | 0600);
	if (fd >= 0 && fd < FDS)
		snprintf(fd_path[fd], PATH_MAX, "%s", path);
	return fd;
}

DIR *fz_opendir(const char *path) { return opendir(host(path)); }

int fz_lstat(const char *path, struct stat *st)
{
	return lstat(host(path), st);
}

struct vfscore_file *vfscore_get_file(int fd)
{
	static struct vnode vn;
	static struct mount mnt;
	static struct dentry de = {&mnt, &vn};
	static struct vfscore_file fp = {&de};

	if (fd < 0 || fd >= FDS)
		return NULL;
	vn = (struct vnode){VROOT, 0755};
	mnt.m_root = &de;
	mnt.m_flags = 0;
	snprintf(mnt.m_path, sizeof(mnt.m_path), "%s", fd_path[fd]);
	return &fp;
}

void vfscore_put_file(struct vfscore_file *fp __unused) {}

/* Unikraft's syscall entry points, as lib/ukcpio calls them: -errno. */
#define RET(x) ((x) < 0 ? -errno : 0)

int uk_syscall_do_open(const char *path, int flags, mode_t mode)
{
	int fd = open(host(path), flags | O_NOFOLLOW, mode | 0600);

	return fd < 0 ? -errno : fd;
}

int uk_syscall_do_close(int fd) { return RET(close(fd)); }

ssize_t uk_syscall_do_write(int fd, const void *p, size_t n)
{
	ssize_t k = write(fd, p, n);

	return k < 0 ? -errno : k;
}

int uk_syscall_do_chmod(const char *path, mode_t mode)
{
	struct stat st;

	if (lstat(host(path), &st))
		return -errno;
	return RET(
	    chmod(host(path), mode | (S_ISDIR(st.st_mode) ? 0700 : 0600)));
}

int uk_syscall_do_utime(const char *path, const struct utimbuf *t)
{
	return RET(utime(host(path), t));
}

int uk_syscall_do_mkdir(const char *path, mode_t mode)
{
	return RET(mkdir(host(path), mode | 0700));
}

int uk_syscall_do_stat(const char *path, struct stat *st)
{
	return RET(stat(host(path), st));
}

int uk_syscall_do_unlinkat(int dirfd, const char *path, int flags)
{
	if (dirfd != AT_FDCWD)
		fz_die("unlinkat with a directory descriptor");
	return RET(unlinkat(AT_FDCWD, host(path), flags));
}

int uk_syscall_do_rename(const char *from, const char *to)
{
	char f[PATH_MAX + sizeof(root)];

	snprintf(f, sizeof(f), "%s", host(from));
	return RET(rename(f, host(to)));
}

/* uk_grants.c lets only regular files and directories with one link through:
 * the extractor must never be asked for a link. Counted, for the target. */
int uk_syscall_do_symlink(const char *target __unused, const char *path)
{
	host(path);
	links++;
	return -EPERM;
}

int uk_syscall_do_link(const char *from __unused, const char *to)
{
	host(to);
	links++;
	return -EPERM;
}

/* ---- WAMR, as uk_runio.c stops a module at the output cap ------------- */

static unsigned int exceptions;

void wasm_runtime_set_exception(wasm_module_inst_t inst __unused,
				const char *exception __unused)
{
	exceptions++;
}

unsigned int fz_exceptions(int reset)
{
	unsigned int n = exceptions;

	if (reset)
		exceptions = 0;
	return n;
}
