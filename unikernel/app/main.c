/* SPDX-License-Identifier: Apache-2.0 */
/*
 * WasmBox unikernel: run one WASI module's _start with WAMR's fast interpreter
 * (ADRs 0002, 0003).
 *
 * With two block devices, the run comes from the run I/O disks (ADR 0004,
 * unikernel/io-format.md): module, argv, env and stdin from the input disk,
 * stdout, stderr and a final status record to the output disk. Without block
 * devices (M1 path), the module is a file in the initrd.
 *
 * Usage (after "--" on the kernel command line): [-t TAG] [/module.wasm]
 * With a tag, every line this program prints starts with "wamr[TAG]:". The
 * host picks a fresh random tag per run; the module never sees it (its argv
 * is only its own path), so it cannot forge the result line.
 */
#include <errno.h>
#include <limits.h>
#include <stddef.h> /* before WAMR's headers: musl then defines offsetof first */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <uk/plat/config.h>
#include <uk/plat/time.h>

#include "bh_read_file.h"
#include "platform_api_vmcore.h"
#include "wasm_export.h"

#include "uk_grants.h"
#include "uk_mem.h"
#include "uk_runio.h"

#define WASM_STACK (64 * 1024)
#ifdef WASMBOX_TEST_TIGHT_STACK_BOUND
#define MIN_NATIVE_STACK (1 * 1024) /* test build: see uk_platform.c */
#else
#define MIN_NATIVE_STACK (256 * 1024)
#endif
#define WASM_HEAP 0

/*
 * Linear memory limit, in 64 KiB pages: 0 keeps the module's own maximum (M1
 * runs). The host sets it with -m BYTES and sizes the guest's RAM to match
 * (#39); a module whose initial memory is over it is refused.
 */
static uint32_t parse_mem_limit(const char *s)
{
	char *end;
	unsigned long long v = strtoull(s, &end, 10);

	if (*s < '0' || *s > '9' || *end || v < 65536 || v > (1ULL << 32) ||
	    v % 65536)
		return 0;
	return (uint32_t)(v / 65536);
}

/*
 * ADR 0007: the WASI preview1 functions a module may import. Every other
 * import is refused at load: WAMR's socket extension (sock_open,
 * sock_connect and the rest: it can't be built out), proc_raise,
 * wasi_unstable, and any other module name. Keep in step with
 * unikernel/README.md.
 */
static const char *const wasi_allowed[] = {
    "args_get",
    "args_sizes_get",
    "clock_res_get",
    "clock_time_get",
    "environ_get",
    "environ_sizes_get",
    "fd_advise",
    "fd_allocate",
    "fd_close",
    "fd_datasync",
    "fd_fdstat_get",
    "fd_fdstat_set_flags",
    "fd_fdstat_set_rights",
    "fd_filestat_get",
    "fd_filestat_set_size",
    "fd_filestat_set_times",
    "fd_pread",
    "fd_prestat_dir_name",
    "fd_prestat_get",
    "fd_pwrite",
    "fd_read",
    "fd_readdir",
    "fd_renumber",
    "fd_seek",
    "fd_sync",
    "fd_tell",
    "fd_write",
    "path_create_directory",
    "path_filestat_get",
    "path_filestat_set_times",
    "path_link",
    "path_open",
    "path_readlink",
    "path_remove_directory",
    "path_rename",
    "path_symlink",
    "path_unlink_file",
    "poll_oneoff",
    "proc_exit",
    "random_get",
    "sched_yield",
    /* preview1's socket functions act only on a socket fd, and none can
     * exist: wasi-libc imports sock_recv into ordinary programs. */
    "sock_accept",
    "sock_recv",
    "sock_send",
    "sock_shutdown",
};

/* Print a module-chosen name safely: printable ASCII only, at most 64. */
static void print_name(const char *s)
{
	int i;

	for (i = 0; s && s[i] && i < 64; i++)
		fputc(s[i] >= 0x20 && s[i] < 0x7f ? s[i] : '?', stderr);
	if (s && s[i])
		fputs("...", stderr);
}

/* 1 if every import is an allowed WASI function, else 0 (and says which). */
static int imports_allowed(wasm_module_t module, const char *pfx)
{
	int32_t n = wasm_runtime_get_import_count(module);
	int32_t i;
	size_t k;

	if (n < 0)
		return 0;
	for (i = 0; i < n; i++) {
		wasm_import_t imp;
		int ok = 0;

		memset(&imp, 0, sizeof(imp));
		wasm_runtime_get_import_type(module, i, &imp);
		if (imp.kind == WASM_IMPORT_EXPORT_KIND_FUNC &&
		    imp.module_name && imp.name &&
		    !strcmp(imp.module_name, "wasi_snapshot_preview1"))
			for (k = 0;
			     k < sizeof(wasi_allowed) / sizeof(wasi_allowed[0]);
			     k++)
				ok |= !strcmp(imp.name, wasi_allowed[k]);
		if (!ok) {
			fprintf(stderr,
				"%s: import not allowed (ADR 0007): ", pfx);
			print_name(imp.module_name);
			fputc('.', stderr);
			print_name(imp.name);
			fputc('\n', stderr);
			return 0;
		}
	}
	return 1;
}

/* A decimal u64; sets *bad on anything else. */
static uint64_t parse_u64(const char *s, int *bad)
{
	char *end;
	unsigned long long v;

	if (*s < '0' || *s > '9') {
		*bad = 1;
		return 0;
	}
	errno = 0;
	v = strtoull(s, &end, 10);
	if (*end || errno == ERANGE)
		*bad = 1;
	return v;
}

/* Fuel: 1..INT_MAX fast-interp instructions (WAMR's counter is an int). */
static long parse_fuel(const char *s)
{
	char *end;
	unsigned long long v;

	if (*s < '0' || *s > '9')
		return 0;
	v = strtoull(s, &end, 10);
	if (*end || v < 1 || v > INT_MAX)
		return 0;
	return (long)v;
}

/* Reads an unsigned LEB128 u32 at *p (< end); 0 on success. */
static int leb_u32(const uint8_t **p, const uint8_t *end, uint32_t *v)
{
	*v = 0;
	for (int shift = 0; shift < 35; shift += 7) {
		if (*p >= end)
			return -1;
		*v |= (uint32_t)(**p & 0x7f) << shift;
		if (!(*(*p)++ & 0x80))
			return 0;
	}
	return -1;
}

/*
 * Does the module run code during instantiation? WAMR runs the start section,
 * and an exported _initialize or __post_instantiate, inside instantiation on
 * an exec env of its own, before the fuel limit can be set (ADR 0005). The
 * module already passed WAMR's loader; a parse failure counts as yes.
 */
static int runs_at_instantiation(wasm_module_t module, const uint8_t *buf,
				 uint32_t size)
{
	const uint8_t *p = buf + 8, *end = buf + size;
	int32_t n = wasm_runtime_get_export_count(module);

	for (int32_t i = 0; i < n; i++) {
		wasm_export_t e;

		wasm_runtime_get_export_type(module, i, &e);
		if (e.kind == WASM_IMPORT_EXPORT_KIND_FUNC && e.name &&
		    (!strcmp(e.name, "_initialize") ||
		     !strcmp(e.name, "__post_instantiate")))
			return 1;
	}
	if (size < 8)
		return 1;
	while (p < end) {
		uint8_t id = *p++;
		uint32_t len;

		if (leb_u32(&p, end, &len) || len > (size_t)(end - p))
			return 1;
		if (id == 8) /* start */
			return 1;
		p += len;
	}
	return 0;
}

int main(int argc, char *argv[])
{
	/* First: the guest's clocks on entering main, for -B (#43). The
	 * monotonic clock starts at Unikraft's time init (after the heap and
	 * IRQ setup); the virtual counter, under KVM, near the VM's creation.
	 */
	unsigned long long main_us = ukplat_monotonic_clock() / 1000;
	unsigned long long cntvct, cntfrq;
	int bench = 0; /* -B 1: print them (bench/m2_coldstart.py) */

	__asm__ __volatile__("isb; mrs %0, cntvct_el0" : "=r"(cntvct));
	__asm__ __volatile__("mrs %0, cntfrq_el0" : "=r"(cntfrq));
	const char *tag = NULL;
	uint32_t mem_pages = 0;
	long fuel = -1; /* -f N: instruction limit (WAMR metering); -1 none */
	int mem_bad = 0, out_bad = 0;
	uint64_t out_cap = UINT64_MAX; /* -o BYTES: output cap (#41) */
	uint64_t tree_cap = 0; /* -T BYTES: copy-out budget (ADR 0007) */
	int tree_bad = 0;
	InstantiationArgs iargs;
	wasm_memory_inst_t mem;
	const char *path = "/hello.wasm";
	char pfx[80] = "wamr";
	char *wasi_argv[1];
	char **run_argv = wasi_argv;
	int run_argc = 1;
	struct runio rio;
	static struct grant grants[GRANTS_MAX]; /* static: ~4.8 KiB */
	const char *maps[GRANTS_MAX];
	uint32_t ngrants = 0;
	char gerr[160];
	char rerr[128];
	int disks;
	RuntimeInitArgs init;
	wasm_module_t module = NULL;
	wasm_module_inst_t inst = NULL;
	char err[128];
	uint32_t size = 0;
	uint8_t *buf;
	int ret = 1;

	while (argc > 2 && argv[1][0] == '-') {
		if (!strcmp(argv[1], "-t"))
			tag = argv[2];
		else if (!strcmp(argv[1], "-o"))
			out_cap = parse_u64(argv[2], &out_bad);
		else if (!strcmp(argv[1], "-B"))
			bench = !strcmp(argv[2], "1");
		else if (!strcmp(argv[1], "-T"))
			tree_cap = parse_u64(argv[2], &tree_bad);
		else if (!strcmp(argv[1], "-f"))
			fuel = parse_fuel(argv[2]);
		else if (!strcmp(argv[1], "-m"))
			mem_bad |= !(mem_pages = parse_mem_limit(argv[2]));
		else
			break;
		argc -= 2;
		argv += 2;
	}
	if (argc > 1)
		path = argv[1];
	if (tag)
		snprintf(pfx, sizeof(pfx), "wamr[%s]", tag);
	if (bench)
		printf("%s: main at %llu us, cntvct %llu, cntfrq %llu\n", pfx,
		       main_us, cntvct, cntfrq);
	wasi_argv[0] = (char *)path;

	/*
	 * WAMR silently skips its native stack overflow check when the platform
	 * cannot tell the stack bounds (uk_platform.c). Refuse to run without
	 * it.
	 */
	{
		uint8_t here;
		uint8_t *bound = os_thread_get_stack_boundary();

		if (!bound || &here <= bound ||
		    (size_t)(&here - bound) < MIN_NATIVE_STACK ||
		    (size_t)(&here - bound) > STACK_SIZE) {
			fprintf(stderr,
				"%s: native stack bounds unknown or too "
				"small (%p, sp~%p)\n",
				pfx, (void *)bound, (void *)&here);
			return 1;
		}
		printf("%s: native stack %zu KiB below sp\n", pfx,
		       (size_t)(&here - bound) / 1024);
	}

	disks = runio_init(&rio, rerr, sizeof(rerr));
	if (disks < 0) {
		fprintf(stderr, "%s: run disks refused: %s\n", pfx, rerr);
		runio_status(RUNIO_KIND_REFUSED, 0);
		return 1;
	}
#ifdef WASMBOX_AOT
	/*
	 * ADR 0009 decisions 2 and 3: the aot kernel runs native code only from
	 * a marked input disk (uk_runio.c takes version 3 only). No initrd
	 * path, whose module carries no mark, and no fuel: WAMR meters only
	 * the interpreter.
	 */
	if (disks != 0 || fuel != -1) {
		fprintf(stderr,
			"%s: the aot kernel runs only from marked disks, "
			"without fuel\n",
			pfx);
		runio_status(RUNIO_KIND_REFUSED, 0);
		return 1;
	}
#endif
	if (out_bad || tree_bad) {
		fprintf(stderr, "%s: bad -%c: a byte count\n", pfx,
			out_bad ? 'o' : 'T');
		runio_status(RUNIO_KIND_REFUSED, 0);
		return 1;
	}
	if (!fuel) {
		fprintf(stderr, "%s: bad -f: 1..%d instructions\n", pfx,
			INT_MAX);
		runio_status(RUNIO_KIND_REFUSED, 0);
		return 1;
	}
	if (mem_bad || (disks == 0 && !mem_pages)) { /* disk runs need -m */
		fprintf(stderr,
			"%s: bad -m: a multiple of 64 KiB, 64 KiB..4 GiB\n",
			pfx);
		runio_status(RUNIO_KIND_REFUSED, 0);
		return 1;
	}
	if (disks == 0 && rio.has_params) {
		/* ADR 0006: the header carries the run's parameters, and the
		 * command line's are ceilings (a pooled slot's limits). Fuel 0
		 * means no limit, so it passes only without a ceiling. -f and
		 * -m were checked above, so a disk run always has -m. */
		const char *over = NULL;

		if (rio.memory / 65536 > mem_pages)
			over = "memory";
		else if (rio.out_cap > out_cap)
			over = "output cap";
		else if (rio.tree_cap > tree_cap)
			over = "tree cap";
		else if (fuel > 0 && (!rio.fuel || rio.fuel > fuel))
			over = "fuel";
		if (over) {
			fprintf(stderr,
				"%s: run disks refused: %s above the "
				"kernel's limit\n",
				pfx, over);
			runio_status(RUNIO_KIND_REFUSED, 0);
			return 1;
		}
		snprintf(pfx, sizeof(pfx), "wamr[%s]", rio.tag);
		mem_pages = (uint32_t)(rio.memory / 65536);
		out_cap = rio.out_cap;
		tree_cap = rio.tree_cap;
		if (fuel > 0 || rio.fuel)
			fuel = rio.fuel ? (long)rio.fuel : -1;
	}
	runio_set_out_cap(out_cap);
	if (disks == 0) {
		path = rio.argv[0];
		run_argv = rio.argv;
		run_argc = (int)rio.argc;
	}

	memset(&init, 0, sizeof(init));
	init.mem_alloc_type = Alloc_With_System_Allocator;
	if (!wasm_runtime_full_init(&init)) {
		fprintf(stderr, "%s: runtime init failed\n", pfx);
		runio_status(RUNIO_KIND_REFUSED, 0);
		return 1;
	}
	if (disks == 0) {
		buf = rio.module;
		size = rio.module_size;
	} else {
		buf = (uint8_t *)bh_read_file_to_buffer(path, &size);
	}
	if (!buf) {
		fprintf(stderr, "%s: cannot read %s\n", pfx, path);
		goto out_runtime;
	}
#ifdef WASMBOX_AOT
	/* The mark says the module is an .aot: wasm, or anything else, is
	 * refused before WAMR's loader sees it (it would take wasm). */
	if (size < 4 || memcmp(buf, "\0aot", 4)) {
		fprintf(stderr, "%s: load: not an AOT module\n", pfx);
		runio_status(RUNIO_KIND_REFUSED, 0);
		goto out_buf;
	}
#endif
#ifdef WASMBOX_AOT
	wasmbox_load_begin(); /* sealed exec: the one grant, inside the load */
	module = wasm_runtime_load(buf, size, err, sizeof(err));
	wasmbox_load_end();
#else
	module = wasm_runtime_load(buf, size, err, sizeof(err));
#endif
	if (!module) {
		fprintf(stderr, "%s: load: %s\n", pfx, err);
		runio_status(RUNIO_KIND_REFUSED, 0);
		goto out_buf;
	}
	if (!imports_allowed(module, pfx)) {
		runio_status(RUNIO_KIND_REFUSED, 0);
		goto out_module;
	}
	if (fuel > 0 && runs_at_instantiation(module, buf, size)) {
		fprintf(stderr,
			"%s: -f: the module runs code at instantiation (a "
			"start section, _initialize or __post_instantiate), "
			"before fuel applies\n",
			pfx);
		runio_status(RUNIO_KIND_REFUSED, 0);
		goto out_module;
	}
	if (disks == 0 && rio.tree) {
		/* ADR 0007: check every grant, then mount them, before the
		 * module can run. Their maps become WASI preopens, fd 3 on. */
		uint32_t i;

		if (grants_check(rio.tree, rio.tree_size, grants, &ngrants,
				 gerr, sizeof(gerr)) ||
		    grants_mount(grants, ngrants, gerr, sizeof(gerr))) {
			fprintf(stderr, "%s: --dir: %s\n", pfx, gerr);
			runio_status(RUNIO_KIND_REFUSED, 0);
			goto out_module;
		}
		free(rio.tree);
		rio.tree = NULL;
		for (i = 0; i < ngrants; i++)
			maps[i] = grants[i].map;
	}
	if (disks == 0)
		wasm_runtime_set_wasi_args_ex(module, NULL, 0, maps, ngrants,
					      (const char **)rio.envp, rio.envc,
					      run_argv, run_argc, rio.fd_in,
					      rio.fd_out, rio.fd_err);
	else
		wasm_runtime_set_wasi_args(module, NULL, 0, NULL, 0, NULL, 0,
					   run_argv, run_argc);
	memset(&iargs, 0, sizeof(iargs));
	iargs.default_stack_size = WASM_STACK;
	iargs.host_managed_heap_size = WASM_HEAP;
	iargs.max_memory_pages = mem_pages;
	inst = wasm_runtime_instantiate_ex(module, &iargs, err, sizeof(err));
	if (!inst) {
		fprintf(stderr, "%s: instantiate: %s\n", pfx, err);
		runio_status(runio_output_over() ? RUNIO_KIND_OUTPUT
						 : RUNIO_KIND_REFUSED,
			     0);
		goto out_module;
	}
	/* Code run at instantiation (a start section, _initialize) can write
	 * past the cap before the stop below is in place: stop here. */
	if (runio_output_over()) {
		fprintf(stderr, "%s: %s at instantiation\n", pfx,
			RUNIO_OUTPUT_LIMIT);
		runio_status(RUNIO_KIND_OUTPUT, 0);
		goto out_inst;
	}
	/*
	 * WAMR keeps the module's initial size when it is over the limit (with
	 * a warning): refuse such a module. Compare bytes, not pages: for a
	 * module without memory.grow, WAMR folds all initial pages into one
	 * page of init x 64 KiB (wasm_loader.c), so a page count says nothing.
	 * Multi-memory is off: one memory.
	 */
	mem = wasm_runtime_get_default_memory(inst);
	if (mem_pages && mem) {
		uint64_t bpp = wasm_memory_get_bytes_per_page(mem);
		uint64_t cur = wasm_memory_get_cur_page_count(mem) * bpp;
		uint64_t max = wasm_memory_get_max_page_count(mem) * bpp;
		uint64_t limit = (uint64_t)mem_pages * 65536;

		if (cur > limit || max > limit) {
			fprintf(stderr,
				"%s: memory: %llu KiB initial, %llu KiB "
				"maximum, limit %llu KiB\n",
				pfx, (unsigned long long)(cur >> 10),
				(unsigned long long)(max >> 10),
				(unsigned long long)(limit >> 10));
			runio_status(RUNIO_KIND_REFUSED, 0);
			goto out_inst;
		}
	}
	if (disks == 0)
		runio_stop_on_overflow(inst);
	if (!wasm_runtime_lookup_function(inst, "_start")) {
		fprintf(stderr, "%s: the module has no _start\n", pfx);
		runio_status(RUNIO_KIND_REFUSED, 0);
		goto out_inst;
	}
	if (fuel > 0) {
#if WASM_ENABLE_INSTRUCTION_METERING != 0
		wasm_exec_env_t env = wasm_runtime_get_exec_env_singleton(inst);

		if (!env) {
			fprintf(stderr, "%s: no exec env for the fuel limit\n",
				pfx);
			runio_status(RUNIO_KIND_REFUSED, 0);
			goto out_inst;
		}
		wasm_runtime_set_instruction_count_limit(env, (int)fuel);
#else
		fprintf(stderr, "%s: -f: this kernel has no metering\n", pfx);
		runio_status(RUNIO_KIND_REFUSED, 0);
		goto out_inst;
#endif
	}
	if (!wasm_application_execute_main(inst, 0, NULL)) {
		const char *exc = wasm_runtime_get_exception(inst);

		fprintf(stderr, "%s: %s\n", pfx, exc);
		/* Exact: other exception texts can carry module-chosen
		 * names (an unlinked import's, say). */
		int kind = RUNIO_KIND_TRAP;

		/* The cap is our own flag, not the text: it can't be faked. */
		if (runio_output_over())
			kind = RUNIO_KIND_OUTPUT;
		else if (exc &&
			 !strcmp(exc, "Exception: instruction limit exceeded"))
			kind = RUNIO_KIND_FUEL;
		runio_status(kind, 0);
		goto out_inst;
	}
	{
		uint32_t code = wasm_runtime_get_wasi_exit_code(inst);

		/* Only after a clean exit, and before the status record: a
		 * run stopped any other way, or killed while this writes,
		 * leaves the host's directories as they were. The instance
		 * goes first: its linear memory and open fds are freed. */
		wasm_runtime_deinstantiate(inst);
		inst = NULL;
		runio_stop_on_overflow(NULL);
		if (runio_output_over()) { /* can't be: proc_exit follows */
			runio_status(RUNIO_KIND_OUTPUT, 0);
			goto out_module;
		}
		grants_copy_out(grants, ngrants, tree_cap, pfx);
		runio_status(RUNIO_KIND_EXIT, code);

		/*
		 * The module's output may not end with a newline: start ours
		 * on a fresh line so the host finds it.
		 */
		printf("\n%s: %s exited with %u\n", pfx, path, (unsigned)code);
		ret = code > 255 ? 255 : (int)code;
	}
out_inst:
	if (inst)
		wasm_runtime_deinstantiate(inst);
out_module:
	wasm_runtime_unload(module);
out_buf:
	if (disks == 0)
		free(buf);
	else
		wasm_runtime_free(buf);
out_runtime:
	wasm_runtime_destroy();
	return ret;
}
