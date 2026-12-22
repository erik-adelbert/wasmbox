/* SPDX-License-Identifier: Apache-2.0 */
/*
 * The Unikraft interfaces the guest's parsers use (unikernel/app/uk_runio.c,
 * uk_grants.c, and Unikraft's lib/ukcpio/cpio.c), for Linux, so that those
 * files build unchanged under libFuzzer (fuzz/README.md). Every uk/ and
 * vfscore/ header beside this file includes it. shim.c implements it: block
 * devices in memory, and a directory that stands for the guest's root.
 */
#ifndef FZ_UK_H
#define FZ_UK_H

/* The system headers first: __unused, below, is a field name in some. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>
#include <utime.h>

#define __unused __attribute__((unused))
#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif
#define ALIGN_UP(v, a) (((v) + (a) - 1) & ~((a) - 1))
#define UK_PAGING_PAGE_SIZE 4096

/* A failed assertion is a finding. */
#define UK_ASSERT(x)                                                           \
	do {                                                                   \
		if (!(x))                                                      \
			fz_die("UK_ASSERT(" #x ")");                           \
	} while (0)
void fz_die(const char *why) __attribute__((noreturn));

/* The messages are formatted, so that a bad argument is seen, and dropped. */
void fz_pr(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#define uk_pr_info(...) fz_pr(__VA_ARGS__)
#define uk_pr_warn(...) fz_pr(__VA_ARGS__)
#define uk_pr_err(...) fz_pr(__VA_ARGS__)

/* ---- uk/alloc.h, uk/allocregion.h ------------------------------------ */
struct uk_alloc;
struct uk_allocregion;
struct uk_alloc *uk_alloc_get_default(void);
void *uk_malloc(struct uk_alloc *a, size_t size);
void *uk_memalign(struct uk_alloc *a, size_t align, size_t size);
void uk_free(struct uk_alloc *a, void *p);
ssize_t uk_alloc_maxalloc(struct uk_alloc *a);
struct uk_allocregion *uk_allocregion_init(void *base, size_t len);
void *uk_allocregion_bump(struct uk_allocregion *ar, size_t size);

/* ---- uk/blkdev.h ------------------------------------------------------ */
typedef size_t __sector;
enum uk_blkreq_op { UK_BLKREQ_READ, UK_BLKREQ_WRITE };
struct uk_blkreq {
	enum uk_blkreq_op operation;
	__sector start_sector, nb_sectors;
	void *aio_buf;
	int result, done;
};
struct uk_blkdev_cap {
	__sector sectors;
	size_t ssize;
	__sector max_sectors_per_req;
	int mode; /* O_RDONLY or O_RDWR */
};
struct uk_blkdev {
	struct uk_blkdev_cap cap;
	uint8_t *data; /* cap.sectors * cap.ssize bytes */
	int started;
};
struct uk_blkdev_conf {
	uint16_t nb_queues;
};
struct uk_blkdev_queue_conf {
	struct uk_alloc *a;
};
struct uk_blkdev_queue_info {
	uint16_t nb_max;
};
unsigned int uk_blkdev_count(void);
struct uk_blkdev *uk_blkdev_get(unsigned int i);
int uk_blkdev_configure(struct uk_blkdev *dev,
			const struct uk_blkdev_conf *conf);
int uk_blkdev_queue_get_info(struct uk_blkdev *dev, uint16_t q,
			     struct uk_blkdev_queue_info *qi);
int uk_blkdev_queue_configure(struct uk_blkdev *dev, uint16_t q, uint16_t n,
			      const struct uk_blkdev_queue_conf *qc);
int uk_blkdev_start(struct uk_blkdev *dev);
const struct uk_blkdev_cap *uk_blkdev_capabilities(struct uk_blkdev *dev);
void uk_blkreq_init(struct uk_blkreq *req, enum uk_blkreq_op op, __sector s,
		    __sector n, void *buf, void *cb, void *cookie);
int uk_blkdev_queue_submit_one(struct uk_blkdev *dev, uint16_t q,
			       struct uk_blkreq *req);
int uk_blkdev_status_successful(int status);
int uk_blkreq_is_done(const struct uk_blkreq *req);
int uk_blkdev_queue_finish_reqs(struct uk_blkdev *dev, uint16_t q);

/* The run's two disks, as QEMU's virt machine lists them (the output disk
 * first). in: a read-only disk of in_sectors; out: a writable one. */
void fz_disks(uint8_t *in, size_t in_sectors, uint8_t *out, size_t out_sectors);

/* ---- uk/file.h, uk/file/nops.h, uk/posix-fd.h, uk/posix-fdtab.h ------- */
struct uk_file;
struct uk_statx {
	uint32_t stx_mask, stx_blksize, stx_nlink;
	uint16_t stx_mode;
	uint64_t stx_ino, stx_size;
};
#define UK_STATX_TYPE 0x1
#define UK_STATX_MODE 0x2
#define UK_STATX_NLINK 0x4
#define UK_STATX_INO 0x100
#define UK_STATX_SIZE 0x200
typedef ssize_t (*uk_file_io_func)(const struct uk_file *f,
				   const struct iovec *iov, size_t iovcnt,
				   size_t off, long flags);
typedef int (*uk_file_getstat_func)(const struct uk_file *f, unsigned int mask,
				    struct uk_statx *arg);
struct uk_file_ops {
	uk_file_io_func read, write;
	uk_file_getstat_func getstat;
	void *mem, *setstat, *ctl;
};
typedef int uk_file_refcnt;
struct uk_file_state {
	int events;
};
#define UK_FILE_REFCNT_INITIALIZER(name) 1
#define UK_FILE_STATE_EVENTS_INITIALIZER(name, ev) {ev}
#define UKFD_POLLIN 1
#define UKFD_POLLOUT 4
#define UKFD_O_NOSEEK 0x10000000
struct uk_file {
	const char *vol;
	void *node;
	const struct uk_file_ops *ops;
	uk_file_refcnt *refcnt;
	struct uk_file_state *state;
	void (*_release)(const struct uk_file *f, int what);
};
void uk_file_static_release(const struct uk_file *f, int what);
ssize_t uk_file_nop_read(const struct uk_file *f, const struct iovec *iov,
			 size_t iovcnt, size_t off, long flags);
ssize_t uk_file_nop_write(const struct uk_file *f, const struct iovec *iov,
			  size_t iovcnt, size_t off, long flags);
#define uk_file_nop_mem NULL
#define uk_file_nop_setstat NULL
#define uk_file_nop_ctl NULL
/* Returns a descriptor, 3 on; fz_file gives its file back. */
int uk_fdtab_open(const struct uk_file *f, unsigned int flags);
const struct uk_file *fz_file(int fd);
void fz_files_reset(void);

/* ---- vfscore, as uk_grants.c's make_readonly reads it ----------------- */
#define VROOT 1
#ifndef MNT_RDONLY
#define MNT_RDONLY 1
#endif
struct dentry;
struct vnode {
	int v_flags;
	mode_t v_mode;
};
struct mount {
	struct dentry *m_root;
	int m_flags;
	char m_path[PATH_MAX];
};
struct dentry {
	struct mount *d_mount;
	struct vnode *d_vnode;
};
struct vfscore_file {
	struct dentry *f_dentry;
};
struct vfscore_file *vfscore_get_file(int fd);
void vfscore_put_file(struct vfscore_file *fp);

/* ---- the guest's root, in a directory of its own ---------------------- */
/*
 * Each takes a guest path, which must be /grants or under it with no ".."
 * component: anything else ends the run as a finding (the checks in
 * uk_grants.c are there to keep the extractor inside the grants). The
 * owner's access bits stay set whatever mode was asked for: the fuzzer
 * isn't root, and a directory it couldn't enter would end the run early.
 * The filesystem underneath is Linux's, not Unikraft's ramfs.
 */
int fz_mkdir(const char *path, mode_t mode);
int fz_mount(const char *src, const char *path, const char *fs,
	     unsigned long flags, const void *data);
int fz_open(const char *path, int flags, ...);
DIR *fz_opendir(const char *path);
int fz_lstat(const char *path, struct stat *st);
/* Empty the root (make it first if needed; it is removed at exit). */
void fz_root_reset(void);
/* How many links (symbolic or hard) the extractor was asked for. */
unsigned int fz_links(void);
/* How often uk_runio.c stopped the module (wasm_runtime_set_exception). */
unsigned int fz_exceptions(int reset);

#endif /* FZ_UK_H */
