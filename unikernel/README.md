# WasmBox unikernel

Unikraft 0.21 with WAMR 2.4.6 built in as a native application (ADR 0002), running modules with
WAMR's fast interpreter (ADR 0003). The target is QEMU `virt` on arm64, built for the Pi 4's Cortex-A72.

```bash
unikernel/build.sh                 # make m1-build: kernel + hello module
unikernel/run.sh                   # make m1-run: boots hello, exits 0 only on "hello from wasm"
unikernel/build.sh product tight wxprobe   # also the test-only kernels
unikernel/tests/run-tests.sh               # 16 behaviour tests, each booted through run.sh
tests/security/wx/test_wx.sh               # W^X: 5 blocked attacks, 2 refusals, 1 control
make m1-test                               # all of the above
```

Builds go to `$WASMBOX_WORK`, by default `~/.cache/wasmbox/unikernel`: about 3.5 GB, kept outside
the repo so that `make check` doesn't lint the fetched sources.

| File | Role |
|---|---|
| `Dockerfile` | Build image: Debian trixie by digest, every package at an exact version, WASI SDK by sha256 |
| `pins.sh` | Unikraft, lib-musl and WAMR commits; the musl tarball's sha256 and its two sources |
| `build.sh` | Fetches the pinned sources, applies `patches/`, builds `product` (and the test-only `tight` and `wxprobe`), checks for LSE atomics. `fc` builds the same code for Firecracker (ADR 0013) with `patches/fc/` applied for that variant alone, and fetches the pinned Firecracker into `out/firecracker/`, with WasmBox's seccomp filter for it (`fc-seccomp.py` cuts the release's own filter down; the release's compiler compiles it to `seccomp.bpf`) |
| `run.sh` | Boots one module under QEMU: KVM if `/dev/kvm` is usable, else TCG (or `WASMBOX_ACCEL`); host QEMU if present, else the build image |
| `defconfig` | Unikraft configuration |
| `app/` | `main.c` (loads and runs the module), `uk_platform.c` (stack bound), `uk_memmap.c` (populated, never-executable mappings), `uk_malloc.c` (bounded host allocations), build glue, the WAMR source list |
| `gen-wamr-sources.sh` | Regenerates `app/wamr-sources.uk` from WAMR's CMake; `--check` compares |
| `tests/` | Behaviour tests (WASM sources and `run-tests.sh`) |

## Run I/O (M2, in progress)

Runs use two virtio-blk disks (ADR 0004), specified in `io-format.md`:
- `host/wasmbox run [--env N=v] [--stdin FILE] [--timeout S] [--max-output N] [--json FILE] MODULE.wasm [ARG...]`
  boots a fresh guest per run, and returns the module's stdout, stderr and exit status
  (`--help` lists the statuses). It uses the host's QEMU if there is one, else the build image
  (TCG). No rebuild per module.
- `host/wbio.py` builds the input disk and parses the output disk, treating it as hostile.
- `tests/wasmbox-test` is the same CLI for tests and benches: it alone takes `--input-disk`,
  which boots a crafted input disk as is (ADR 0009 decision 4). Not for the product: there is no
  packaging yet, so it sits beside `host/wasmbox` in a checkout, harmless under same-uid trust.
- Guest side: `app/uk_runio.c` (disks by flag and magic, polled virtio-blk I/O, the module's
  stdio as ukfile objects). With no block device the guest keeps the M1 initrd path, which
  `run.sh` and the M1 tests use.
- Memory (#39): `--memory SIZE` (default 64M) caps the module's linear memory; the guest gets
  `-m BYTES` on its command line and passes it to WAMR, and refuses a module whose initial
  memory is over it. Guest RAM is 2 x limit + 1.5 x module + 17 x code section + 32 MiB,
  measured: a grow reallocates, so old and new memory coexist, and fast-interp code is about
  16 x its bytecode (see `host/wbcli.py`). Guest RAM, not `--memory`, bounds tables, code and
  WASI buffers: they fail cleanly when it runs out. A run needing more RAM than the machine
  has is a host-error.
- CPU (#40, ADR 0005): `--cpu-ms N` limits QEMU's CPU time (status `cpu-limit`), for any
  module, host calls included. `--fuel N` limits fast-interp instructions (status `fuel`,
  deterministic, at most 2^31-1); it runs on the `fuel` kernel (`build.sh fuel`: the product
  plus WAMR's metering, 8 to 15% slower on the Pi). Every limit exits with 124.
- Wall clock and output (#41): `--timeout S` covers boot, the run (sleeping included) and the
  output drain (status `timeout`). `--max-output N` caps the output log (stdout + stderr, plus
  8 bytes per write); the guest gets `-o N`, keeps what fits of the write that crosses it, and
  stops the module there (status `output-limit`, `truncated` set). The host reads at most the
  output disk, so its memory doesn't grow with what the module tries to write.
- Tests: `host/test_wbio.py` (format, 24 unit tests) and `tests/test_run.py` (end-to-end
  runs), both from `run-tests.sh`.

## WASI surface (ADR 0007, #42)

The guest checks a module's imports when it loads it, and refuses (status `refused`, naming the
import) anything outside this list. Tests: `tests/security/wasi/test_wasi.py`, one run per
refused function.

| Functions | Status | Why |
|---|---|---|
| `args_*`, `environ_*`, `clock_*`, `random_get`, `sched_yield`, `poll_oneoff`, `proc_exit` | supported | |
| `fd_*` (21) and `path_*` (10) | supported | Files exist only under granted directories (`--dir`, below): with none, a module has no files. |
| `sock_accept`, `sock_recv`, `sock_send`, `sock_shutdown` | supported, always fail | wasi-libc imports `sock_recv` into ordinary programs. They reach musl socket syscalls that this kernel doesn't implement (ENOSYS). Tested on fds 0 to 15, and against the kernel's symbols. |
| WAMR's socket extension: `sock_open`, `sock_connect`, `sock_bind`, `sock_listen`, `sock_addr_resolve` and 43 more | refused | The only way to create a socket. WAMR can't build them out, so the loader refuses them. |
| `proc_raise` | refused | Not needed; deprecated in preview1. |
| anything under `wasi_unstable`, or any other module name | refused | WAMR registers preview0 too. An unlinked import would trap only when called, with a name the module chose. |
| non-function imports (memory, table, global) | refused | |

**Directory grants** (`--dir HOST:GUEST[:ro]`, ADR 0007 section 2):
- **The host packs, the guest unpacks.** The host packs each granted directory into a CPIO
  archive on the input disk (the tree region, `io-format.md`), refusing symlinks and special
  files. The guest checks the whole region, extracts each grant into its own ramfs, makes it
  read-only, and preopens it at `GUEST`.
- **A copy, never the host directory.** Guest RAM grows with the grants: the kernel's buddy
  allocator rounds the tree and each file up to a power of two, and every file or directory
  costs about 16 KiB more (measured). `--dir-max` (default 64M) bounds the bytes, and grants
  hold at most 16384 files and directories. Hard-linked files are refused: another name for
  one may lie outside the grant.
- **Read-write grants (`:rw`, #62) are copied back** when the module exits, with any code: the
  guest writes the grant back as an archive on the output disk, and the host checks it as
  hostile in a fresh directory before swapping it in (`io-format.md`, tree records). After a
  trap, a limit or a crash, the host directory is left as it was. Files come back 0644 or 0755,
  directories 0755, and times aren't kept. `--dir-out-max` (default `--dir-max`) caps what all
  `:rw` grants bring back; a grant over what is left isn't written back. Whenever a `:rw` grant
  isn't written back after an exit, `wasmbox` exits 126 and the JSON's `grants` say why.
- **Tests:** `tests/security/wasi/test_grants.py`: escapes, every write call, crafted trees.

There is no network either way: the kernel has no network stack and no socket syscalls, and
QEMU runs with `-nic none`. The tests check all three.

## The AOT compiler (ADR 0009, #147)

`unikernel/build-wamrc.sh` builds the product's `wamrc` as a bundle in `out/wamrc/`. It is built
from the pinned WAMR commit with `patches/wamr-*.patch`, against Debian's LLVM 19 pinned by
version, on the base image `Dockerfile` pins by digest. The runtime image's id is recorded in
`wamrc.txt`.

The bundle holds `wamrc`, every library it loads (`libLLVM` and the rest) and the image's own
dynamic loader. The CLI runs it directly in a jail, never through a container runtime, as:

    lib/ld-linux-aarch64.so.1 --inhibit-cache --library-path lib wamrc ...

so the host's libc plays no part. `SHA256SUMS` lists every file; the bundle is about 150 MB.

`host/wbaot.py` runs it: the bundle checked against `SHA256SUMS`, then `wamrc` in its own jail
(`wbjail`, with no system paths: read and execute on the bundle, read on a copy of the module,
write on the output and the stack-usage report, both created empty beforehand; its stdout and
stderr to a log file). Its seccomp filter is an allowlist, the syscalls a compile makes
(traced, CPython's included): no socket, no fork, no `setsid`, signals only to itself. rlimits
cap the output and the log, memory and CPU; the process group is killed past a wall-clock
timeout and after every compile. Its output is read with `O_NOFOLLOW`, as a regular file below
a size bound, and its code is scanned for LSE atomics. A failure is a `CompileError`, never a
fallback.

`wasmbox run --aot` (#148) compiles through it and boots the `.aot` on the aot kernel
(`out/aot/`, `unikernel/build.sh aot`), with the header's AOT mark. `host/wbcache.py` keeps the
results per user, in `$XDG_CACHE_HOME/wasmbox/aot` (or `$WASMBOX_AOT_CACHE`), a 0700 directory
of the user's, checked as the pool checks its root. The key covers the module, the bundle and
the flags. An entry is written then renamed, after the output's checks, and is checked again
on every read (its recorded sha256, and the same checks as a fresh output). The cache is
bounded (`$WASMBOX_AOT_CACHE_MAX`, default 1 GiB), least recently used out first. A `:rw` grant
over it is refused. The JSON's `mode` is `interp` or `aot`, with `aot_cache` (`hit`, `miss`, or
why an entry was dropped) and the `.aot`'s sha256. `wasmbox pool --aot` (#149) keeps slots on the aot kernel; they
serve only `--aot` runs, as a pool serves only runs of its own kernel, and any other run goes
cold.

The blessed runtimes (ADR 0009 decision 11, #150) are listed in `blessed.json`, a protected
path: per runtime, its wasm (URL, the download's and the wasm's sha256, a zip's member) and its
`.aot` (sha256, size), with the `wamrc` bundle (its `SHA256SUMS`) and flags that make it.
`build-blessed.sh` (`host/wbblessed.py`) fetches each wasm, checks it, compiles it in the
jail, and writes `out/blessed/NAME.aot` only if it has exactly the pinned sha256 and no LSE
atomic; anything else fails the build and removes a stale file. CI builds them on every run
(QuickJS and CPython: under two minutes on an arm64 runner).

`wasmbox run` uses them by default (#151): a wasm whose size, then sha256, is a listed
runtime's boots `out/blessed/NAME.aot` on the aot kernel, cold, and reports mode `aot-blessed`.
The `.aot` is opened with `O_NOFOLLOW`, must be a regular file, and is read and hashed before
every boot; those bytes are what is packed, and any others refuse the run. Not built, the run
is interpreted, its JSON's `blessed_note` saying why. `--interp`, `--fuel` and `--kernel` run
as asked. The CLI runs from its checkout, with no install step, so it reads the list from its
own code tree, which no `:rw` grant may reach, as no grant may reach the work directory holding
the `.aot` files.

## `run.sh` exit status

- **No module given:** 0 only if the guest prints `hello from wasm` and the module exits 0.
- **A module given:** the module's exit status, or 125 if WAMR reports an exception or no result.
- **Failures:** 124 if the timeout fires (60 s under KVM, 300 s under TCG, `-t` to change it), 126
  if QEMU itself fails.

Nothing inside the guest bounds CPU time, so the timeout is the only CPU limit (the `loop` test).

## What the tests cover

`tests/run-tests.sh` boots each module through `run.sh` and checks both its output and its exit status:
- **exit status:** `hello`, `exit3`, `nonl` (output without a final newline), `exit256` (must not wrap to 0);
- **a module forging the verdict:** `forge` prints fake result lines, then traps. Only lines tagged
  with the run's random tag count (`run.sh`);
- **out-of-bounds stores:** `oob`, `oob_edge`, `oob_wrap` (far, at the memory end, and a 32-bit wrap;
  the script checks clang kept the dynamic base);
- **runaway recursion:** `recurse`;
- **memory growth until a clean refusal:** `grow`, and `heapoom`: right after the refusal, a 2 MiB host
  allocation must still work, and 192 MiB and 256 MiB ones must be refused cleanly (#28);
- **WASI `random_get`:** `random`;
- **no file access, through wasi-libc and through raw WASI calls:** `escape`, `wasi_escape`;
- **a module that never ends:** `loop`, which the timeout must stop;
- **WAMR's native stack check firing on the test-only kernel:** `tight` hello.

With `SKIP_MODULE_BUILD=1`, the script reuses the modules already in `$WASMBOX_WORK/out/tests`, so a
host without Docker (the Pi) can run it. The findings behind each test are in
`design/research/m1-spike/README.md` (N3, N6, N7).

**W^X** (`tests/security/wx/`, protected): the `wxprobe` kernel is the product config with
`wxprobe.c` in place of `main.c`. Code written to `malloc` and `mmap` memory (RW and RWX) must not
run, and writes to `.text` and `.rodata` must fault: each of these must end in a guest crash that
`run.sh` names. The control, RW then `mprotect` to RX, must run, and `uk_memmap.c` must refuse
executable memory. Without paging, all 5 attacks go through and the test fails.

## Known gaps

- **W^X relies on a Unikraft assertion for heap and mmap memory.** Paging and W^X are on (#24),
  but `ukvmem` misclassifies an exec fault on a present heap page as a read, and only the assertion
  at `vma_anon.c:39` stops it, so `CONFIG_LIBUKDEBUG_ENABLE_ASSERT` must stay on. Writes to `.text`
  and `.rodata` fault directly.
- **Memory is committed up front.** `app/uk_memmap.c` populates every mapping, so a module's linear
  memory costs its full size in RAM at once, and `memory.grow` copies it (Unikraft has no real
  `mremap`): a grow needs the old size plus the new size at its peak.
- **16 MiB of RAM is held back from linear memory** for Unikraft's heap, which is demand-paged
  over the same frames (#28, `app/uk_memmap.c`), and **every WAMR host allocation is checked
  against the free RAM** (`app/uk_malloc.c`, 4 MiB margin): a module can make WAMR allocate a
  size it chooses (`sock_recv`, `fd_write`), and an oversized request is refused, not crashed on.
  Allocations made outside WAMR (libc, Unikraft) are not checked; they are small.
- **Packages pinned to exact versions, not to a snapshot.** The sandbox's build containers can't
  reach snapshot.debian.org. When Debian drops a version, the image build fails and the pin must be
  bumped.
- **arm64 hosts only.**
- **Only the build is reproducible, not the image bytes:** a rebuild isn't checked to give an
  identical kernel.
- **No `NDEBUG`** (see `gen-wamr-sources.sh`): plain `assert()` calls in WAMR (e.g. libc-wasi) stay
  on. WAMR's `bh_assert` is off (`BH_DEBUG=0`), as in its release builds.
- **Flags `wamr-sources.uk` doesn't carry over:** `--check` compares sources, macros and include
  paths only. WAMR's `-std=gnu99`, `-Os`, `-fPIC`, `-ffunction-sections` and `-Wshadow` are left
  out; Unikraft's own flags apply instead.

## Bumping a pin

1. Change `pins.sh` or the `Dockerfile`.
2. Rebuild with `build.sh product tight wxprobe`.
3. Run `gen-wamr-sources.sh --check` (after a WAMR bump, regenerate, and review the diff against the
   overrides in `app/Makefile.uk`).
4. Run `tests/run-tests.sh` and `tests/security/wx/test_wx.sh` (or just `make m1-test`).

Performance numbers come from the Pi only.
