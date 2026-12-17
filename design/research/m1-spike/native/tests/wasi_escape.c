/*
 * Ask the runtime directly (not through wasi-libc's preopen table): no fd may
 * be a preopened directory, and path_open must fail for every path on every
 * candidate fd.
 */
#include <stdio.h>
#include <wasi/api.h>

static const char *const paths[] = {"hello.wasm", "/hello.wasm",
				    "../hello.wasm", "."};

int main(void)
{
	int bad = 0;

	for (__wasi_fd_t fd = 0; fd <= 10; fd++) {
		__wasi_prestat_t ps;

		if (__wasi_fd_prestat_get(fd, &ps) == __WASI_ERRNO_SUCCESS) {
			printf("wasi_escape: fd %u is a PREOPEN\n",
			       (unsigned)fd);
			bad = 1;
		}
	}
	for (unsigned i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
		for (__wasi_fd_t fd = 0; fd <= 10; fd++) {
			__wasi_fd_t out;

			if (__wasi_path_open(fd, 0, paths[i], 0,
					     __WASI_RIGHTS_FD_READ, 0, 0,
					     &out) == __WASI_ERRNO_SUCCESS) {
				printf("wasi_escape: path_open %s via fd %u "
				       "OPENED\n",
				       paths[i], (unsigned)fd);
				bad = 1;
			}
		}
	}
	puts(bad ? "wasi_escape: FAILED"
		 : "wasi_escape: no preopen, every path_open refused");
	return bad;
}
