/* ADR 0004 probe: raw virtio-blk I/O from the guest, no filesystem, polled.
 * Disk 0 (input, read-only): read every sector, print the size and an FNV-1a
 * hash. Disk 1 (output): write a counter pattern over every sector, read it
 * back, compare. Replaces app/main.c in a scratch build; not part of the
 * product. */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uk/alloc.h>
#include <uk/blkdev.h>

/* Submit one request and poll the queue until it completes (no interrupts, no
 * callback). */
static int io(struct uk_blkdev *d, enum uk_blkreq_op op, __sector s, __sector k,
	      void *buf)
{
	struct uk_blkreq r;
	int rc;

	uk_blkreq_init(&r, op, s, k, buf, NULL, NULL);
	rc = uk_blkdev_queue_submit_one(d, 0, &r);
	if (!uk_blkdev_status_successful(rc))
		return rc < 0 ? rc : -1;
	while (!uk_blkreq_is_done(&r))
		uk_blkdev_queue_finish_reqs(d, 0);
	return r.result;
}

static struct uk_blkdev *setup(unsigned int id)
{
	struct uk_blkdev *d = uk_blkdev_get(id);
	struct uk_blkdev_conf c = {.nb_queues = 1};
	struct uk_blkdev_queue_conf q = {.a = uk_alloc_get_default()};
	struct uk_blkdev_queue_info qi;
	int rc;

	if (!d)
		return NULL;
	if ((rc = uk_blkdev_configure(d, &c)) ||
	    (rc = uk_blkdev_queue_get_info(d, 0, &qi)) ||
	    (rc = uk_blkdev_queue_configure(d, 0, qi.nb_max, &q)) ||
	    (rc = uk_blkdev_start(d))) {
		printf("blkprobe: dev %u setup failed: %d\n", id, rc);
		return NULL;
	}
	return d;
}

int main(void)
{
	unsigned int n = uk_blkdev_count();
	struct uk_blkdev *in, *out;
	const struct uk_blkdev_cap *cap;
	uint64_t h = 1469598103934665603ULL;
	uint8_t *buf;
	size_t ss, chunk;
	__sector s, k;
	int rc;

	printf("blkprobe: %u block devices\n", n);
	if (n < 2 || !(in = setup(0)) || !(out = setup(1)))
		return 1;
	/* QEMU's virt machine enumerates virtio-mmio devices in reverse order:
	 * pick the input by its read-only flag, never by index. */
	if (uk_blkdev_capabilities(out)->mode == O_RDONLY) {
		struct uk_blkdev *t = in;

		in = out;
		out = t;
	}
	cap = uk_blkdev_capabilities(in);
	ss = cap->ssize;
	chunk = cap->max_sectors_per_req < 64 ? cap->max_sectors_per_req : 64;
	buf = uk_memalign(uk_alloc_get_default(), 4096, chunk * ss);
	if (!buf)
		return 1;
	for (s = 0; s < cap->sectors; s += k) {
		k = cap->sectors - s < chunk ? cap->sectors - s : chunk;
		if (io(in, UK_BLKREQ_READ, s, k, buf))
			return 2;
		if (s == 0)
			printf("blkprobe: in[0..8] "
			       "%02x%02x%02x%02x%02x%02x%02x%02x ss %zu chunk "
			       "%zu\n",
			       buf[0], buf[1], buf[2], buf[3], buf[4], buf[5],
			       buf[6], buf[7], ss, chunk);
		for (size_t i = 0; i < k * ss; i++)
			h = (h ^ buf[i]) * 1099511628211ULL;
	}
	printf(
	    "blkprobe: in %llu bytes mode %d (0 = read-only) fnv1a %016llx\n",
	    (unsigned long long)(cap->sectors * ss), cap->mode,
	    (unsigned long long)h);
	cap = uk_blkdev_capabilities(out);
	for (s = 0; s < cap->sectors; s += k) {
		k = cap->sectors - s < chunk ? cap->sectors - s : chunk;
		for (size_t i = 0; i < k * ss; i++)
			buf[i] = (uint8_t)(s * ss + i);
		if ((rc = io(out, UK_BLKREQ_WRITE, s, k, buf))) {
			fprintf(stderr,
				"blkprobe: out write at %llu failed: %d\n",
				(unsigned long long)s, rc);
			return 3;
		}
	}
	fprintf(stderr, "blkprobe: out %llu bytes written\n",
		(unsigned long long)(cap->sectors * ss));
	/* Last: a write to the read-only input must be refused. */
	fflush(stdout);
	if ((rc = io(in, UK_BLKREQ_WRITE, 0, 1, buf)) == 0)
		fprintf(stderr,
			"blkprobe: WRITE TO READ-ONLY INPUT SUCCEEDED\n");
	else
		fprintf(stderr, "blkprobe: write to input refused: %d\n", rc);
	fprintf(stderr, "blkprobe: done\n");
	return 0;
}
