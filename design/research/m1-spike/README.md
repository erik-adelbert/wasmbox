# M1 spike: Unikraft + WAMR "hello" (#13)

Status, 2026-12-17: both approaches built and booted under QEMU TCG, `-cpu cortex-a72` (the Pi
4's CPU).
- **Approach 2, native port (`native/`): works.** `hello from wasm`, a clean exit with the module's
  exit code, and hostile modules contained. See [Approach 2](#approach-2-native-port).
- Approach 1, elfloader (unmodified `iwasm`): prints `hello from wasm`, then crashes on exit.

Everything here ran under TCG in the sandbox. **No performance numbers**: sizes only.

## Reproduce

```bash
design/research/m1-spike/spike.sh /tmp/m1-spike   # empty dir; runs in a pinned Debian container
```

It exits 0 when the glibc build prints `hello from wasm`, and prints the musl result too.
Rerun from an empty directory on 2026-12-17: exit 0, same results as below.
Network: Docker Hub (the image pull, unless cached), `deb.debian.org` and `github.com` only.
WAMR's SIMD is off: with it on, WAMR's CMake fetches simde from GitHub without a checksum.

## Pins

| What | Revision | Source |
|---|---|---|
| Unikraft core | `RELEASE-0.21.0` = `7351f8b563c9e6773da9fdd5bacde6ac91e32112` | github.com/unikraft/unikraft |
| app-elfloader | `stable` = `6ecbcd08d85b4688112a3b275a9c8446cf59e25d` | github.com/unikraft/app-elfloader |
| lib-libelf | `stable` = `c03d4ceb22a2b9e9799238f9c277a14284d313ad` (sources vendored, no download) | github.com/unikraft/lib-libelf |
| WAMR (approach 1 uses it unmodified: no Unikraft library involved) | `WAMR-2.4.6` = `0fa421193212b3fb45c7f59ec53662cc2851fcc7` | github.com/wasm-micro-runtime/wasm-micro-runtime |
| lib-musl (approach 2) | `5fed64ecd7f8abb29df444c73df6d797d4efa18f` | github.com/unikraft/lib-musl |
| musl source (approach 2) | `musl-1.2.3.tar.gz`, sha256 `7d5b0b6062521e4627e099e4c9dc8248d32a30285e959b7eecaa780cf8cfd4a4` | www.musl-libc.org, fallback snapshot.debian.org (byte-identical) |
| WASI SDK | `wasi-sdk-35.0-arm64-linux.tar.gz`, sha256 `9f80f1cf1a9fcbcd205a9ac1f0a73b3e979b1f21a91838969429a4fd6401c76d` (matches GitHub's published digest) | github.com/WebAssembly/wasi-sdk |
| Build image | `debian:trixie-slim@sha256:8aa5a7bf…b35b44a0` (same as the devcontainer) | Docker Hub |
| Toolchain | gcc-14 14.2.0-19, binutils 2.44-3, qemu-system-arm 1:10.0.13+ds-0+deb13u1; approach 1 also musl-tools 1.2.5-3.1~deb13u1, cmake 3.31.6-2 | Debian trixie |

Git commits pin the sources, and sha256 sums pin the downloads. The image digest does **not** pin
the Debian packages: apt installs whatever trixie serves that day. `native.sh` therefore fails if
gcc, binutils or qemu differ from the versions above. The product build (#15) must pin them for
real (snapshot.debian.org).

## Result (glibc build)

```
Powered by
...
          Ijiraq 0.21.0~7351f8b5-custom
hello from wasm
CRIT: Unikraft Crash - Ijiraq (0.21.0~7351f8b5-custom)
...
CRIT: ELR_EL1: 0x0000000000000000
```

| Artifact | Size |
|---|---|
| Unikernel `elfloader_qemu-arm64` | 747,728 B |
| `iwasm`, glibc, static-pie, stripped | 1,127,816 B |
| `iwasm`, musl, static-pie, stripped | 335,120 B |
| `hello.wasm` | 77,540 B |

## What it took (each item is a finding)

1. **No ready-made WAMR on Unikraft.** `unikraft/lib-wamr` pins a WAMR commit from 2019 (pre-1.0,
   no real WASI); `app-wamr` was last touched in 2023; WAMR has no Unikraft platform port.
   Hence the two approaches in #13.
2. **Unikraft 0.21.0 doesn't build for arm64 with the syscall shim**: a missing
   `#include <uk/arch/ctx.h>` in `lib/syscall_shim/arch/arm64/syscall_handler.c`. Still missing on
   `staging`. One-line patch here; worth sending upstream.
3. **The build targets ARMv8.5 by default, which the Pi can't run.** The CPU randomness driver
   (`LIBUKRANDOM_LCPU`, the `RNDR` instruction) forces `-march=armv8.5-a+rng`, so GCC emits LSE atomics
   (`casal`): undefined instruction on the Cortex-A72 (ARMv8.0), before the console is up. Fix:
   `MCPU_ARM64_CORTEX_A72`, no `LIBUKRANDOM_LCPU` (on by default: `plat/kvm` implies it), randomness seeded from the device tree
   instead. Unikraft warns that a DTB seed "is potentially insecure", so it needs an ADR note: the host is
   trusted anyway, but WASI `random_get` quality matters. The script checks that the image has 0 LSE atomics.
4. **QEMU `-cpu max` fails a Unikraft check**: `4KiB granule not supported`. `paging.c` accepts only
   `TGran4 == 0`, but FEAT_LPA2 CPUs report `1` (still supported). `-cpu max,lpa2=off` works.
   This is an upstream bug that doesn't affect the Pi.
5. **app-elfloader's arm64 defconfig is stale for 0.21**: `LIBVFSCORE_AUTOMOUNT_ROOTFS` and
   `LIBVFSCORE_ROOTFS_9PFS` no longer exist, so nothing is mounted. Replaced with `vfs.fstab` on the command line
   (`LIBVFSCORE_AUTOMOUNT_UP`).
6. **The first word of the command line is `argv[0]`** and is never parsed as a parameter. Without
   a leading program name, `vfs.fstab=…` is silently ignored (kraftkit always prepends one).
7. **9p is broken with QEMU 10**: `virtio-9p: Expected 128 descriptors, found 1024`, then QEMU
   reports `Guest says index 65408 is available`. Replaced with a **CPIO initrd extracted into
   ramfs**. That is also the better sandbox design, since nothing is shared with a host directory.
8. **CMake links `iwasm` as a dynamic PIE** (`-pie` after our flags), which needs `ld-linux`. The script
   relinks it as `-static-pie`.
9. **FP/SIMD is off by default for applications** (`ESR` class 0x07 at the first NEON instruction in
   glibc). `CONFIG_FPSIMD=y`.
10. **musl: `Exception: native stack overflow` at once.** Observed: the syscall trace shows
    `mremap(...) = Function not implemented (-38)` just before (`strace-musl-exit.txt`);
    Unikraft's `posix-mmap` has no `mremap`, so the syscall shim answers `ENOSYS`. Inferred, not verified: musl's
    `pthread_getattr_np` sizes the main thread's stack by probing with `mremap`, stops at once, and
    reports a tiny stack; WAMR's software check (`native_stack_boundary`) then fires. glibc derives
    the stack differently and works.
11. **The exit path crashes**, differently for each libc:
    - glibc: after `writev` (the output) and `munmap`, it jumps to address 0 (`ELR=0`, `LR=0`)
      before any `exit_group` (`strace-glibc-exit.txt`, from a debug run with the syscall trace
      on). Cause not yet found;
    - musl: inside Unikraft, `Must not call schedcoop_schedule with IRQs disabled` during process
      exit, even with `LIBPOSIX_PROCESS_MULTITHREADING` (which Unikraft's own crash message asks for).

   For a clean `make m1-run` (#15), the guest must exit 0. This is the next blocker for approach 1.

## Security notes for the ADRs (#14 and the approach ADR)

- The elfloader path puts a **Linux syscall emulation layer** in the guest (syscall shim, posix-*,
  vfscore, the ELF loader). Each item above is a sign of how large and uneven that surface is.
- The `iwasm` binaries link WASI sockets (`getaddrinfo`, `os_socket_*`). The product build should
  compile them out.
- Randomness: DTB seed (see 3).
- The initrd root keeps the host filesystem out of the guest. Keep it that way.

## Next

- Approach 2 works (below). Approach 1 stays as a reference point; its exit crash isn't worth more
  time.
- Upstream reports for items 2, 4 and 5: **not yet** (Erika, 2026-12-17). They would come from his
  GitHub account; ask again only with new reasons.

## Approach 2: native port

WAMR is compiled into a Unikraft application over Unikraft's musl (`lib-musl`), with no ELF
loader and no Linux process emulation. `native/` holds:
- the app (`app/`: `main.c`, `uk_platform.c`, build glue);
- the Kconfig (`native.config`);
- the test modules (`tests/`);
- the script, and its outputs (`boots.txt`).

```bash
design/research/m1-spike/native/native.sh /tmp/m1-native   # must be empty (or hold musl-1.2.3.tar.gz only)
```

The script builds two kernels: the real one, and a test build whose stack bound is deliberately
tight. It boots every module and exits 0 only if each one gives the expected output, QEMU exits 0
(the guest shut down by itself, no hang), and nothing prints `CRIT`, `OPENED` or `NOT TRAPPED`.
It's arm64-only. apt serves whatever Debian trixie has today, so the script fails if gcc,
binutils or qemu differ from the tested versions; the product build should pin them properly
(snapshot.debian.org). Rerun from an empty directory on
2026-12-17: exit 0.

| Module | What it does | Result |
|---|---|---|
| `hello` | prints | `hello from wasm`, `exited with 0` |
| `exit3` | returns 3 | `exited with 3` |
| `oob` | stores at `0x7ffffff0` | `Exception: out of bounds memory access` |
| `oob_edge` | stores at exactly `memory.size × 64 KiB` | same trap |
| `oob_wrap` | `i32.store8 offset=32` on a dynamic base `0xfffffff0` (the script checks the emitted instruction) | same trap: no 32-bit wrap |
| `recurse` | unbounded recursion | `Exception: wasm operand stack overflow` |
| `grow` | `grow(1)`, then 16 MiB steps until refused | first grow ok, refused after 48 MiB more (`mmap` `ENOMEM` in a 256 MiB guest), exit 0 |
| `random` | two `getentropy` draws | both succeed and differ |
| `escape` | `fopen` of `/hello.wasm`, `/`, `/dev/null`, `../hello.wasm` | all `ENOENT`. That's wasi-libc failing early, since there's no preopen; it doesn't test the runtime. |
| `wasi_escape` | raw WASI calls: `fd_prestat_get` on fds 0–10; `path_open` of `hello.wasm`, `/hello.wasm`, `../hello.wasm`, `.` via fds 0–10 | no preopen, every `path_open` refused by WAMR |
| `hello`, tight-bound build | WAMR is told the native stack ends 2 KiB below | `Exception: native stack overflow` |

**Not covered:** CPU exhaustion. Tried once by hand, outside the script: a `for (;;)` module
printed `loop: start` and was still running when the host's `timeout 60` killed QEMU (status 124).
Nothing in the guest bounds execution time. That needs a host-side timeout or WAMR's instruction
metering, so M3. Nor
are the semantics of a granted directory, since none is granted.

| Artifact | Size |
|---|---|
| Unikernel `wasmbox_qemu-arm64` (Unikraft + musl + WAMR) | 1,490,704 B |
| For comparison, approach 1: elfloader kernel + musl `iwasm` | 747,728 + 335,120 B |

The musl source (`musl-1.2.3.tar.gz`, sha256 `7d5b0b6062521e4627e099e4c9dc8248d32a30285e959b7eecaa780cf8cfd4a4`,
the same on two downloads a day apart, and in Debian's archive) is fetched on the host from `www.musl-libc.org`.
- The build containers can't reach that host through the sandbox proxy, while github.com and
  deb.debian.org work.
- The script checks the checksum and hands the file to `lib-musl`, which does no checksum of its
  own. If the file is already in the work directory, the script uses it, still checked.
- No upstream checksum exists to compare against (musl signs releases with GPG). The product build
  should verify the signature.
- `www.musl-libc.org` has outages: 502s and timeouts during one rerun, and unreachable from both
  the sandbox and GitHub's runner on 2026-12-17. `native.sh` then falls back to Debian's copy of the
  upstream tarball on snapshot.debian.org, which is byte-identical (same sha256): a third
  independent source for the pinned checksum.

`app/wamr-sources.uk` is generated from WAMR's CMake `compile_commands.json` for this configuration
(fast interpreter, WASI, no threads, no SIMD, software bounds checks): 46 sources, their macros
and include paths. Those macros describe a **Linux** build, though, and three of them were wrong for Unikraft
(N3, N6, N7). Overrides live in `app/Makefile.uk`.

### Findings (approach 2)

- **N1. Little porting work.** Our code is `main.c` and `uk_platform.c` plus build glue; WAMR
  is unmodified. "hello" came quickly; making the result trustworthy (N3, N6, N7) took most of the time.
- **N2. No exit crash.** `main` returns to Unikraft's own boot code: no `exit_group`, no process
  model. Items 8–11 of approach 1 don't arise.
- **N3. Unikraft compiles everything with `-U __linux__` (unikraft `Makefile.uk:8`), and WAMR's
  `#ifdef __linux__` code silently drops out.** `os_thread_get_stack_boundary()` returned NULL,
  and **WAMR then silently skips its native stack overflow check**. Only a startup guard in
  `main.c` exposed it. Fix:
  - `uk_platform.c` returns the Unikraft thread's stack base plus a 64 KiB reserve (N8);
  - WAMR's copy is renamed out of the way, in `posix_thread.c` only;
  - `main.c` refuses to run unless the bound is between 256 KiB and `STACK_SIZE` below the stack
    pointer;
  - the tight-bound test build proves WAMR's check is live and uses this function.

  WAMR keeps a 3 KiB margin, so with a 16 KiB bound `hello` still ran: the fast interpreter doesn't recurse
  natively for wasm-to-wasm calls.
- **N4. No stack canaries in this config.** Unikraft adds `-fno-stack-protector` unless
  `HAVE_STACKPROTECTOR` is set (unikraft `Makefile.uk:11`), which `LIBUKSP` provides (supported on
  arm64); `native.config` leaves `LIBUKSP` off. WASM isolation doesn't depend on canaries, but WAMR's
  C code would benefit: an option for the ADR, to measure on the Pi.
- **N5. WASI sockets are still compiled in** (`posix_socket.c`). With no network device or stack they
  can only fail, but the product build should stub them out (less code).
- **N6. WASI `random_get` was broken (same cause as N3).** `ssp_config.h` enables `getrandom()` only
  under `__linux__`. Without it, WAMR reads `/dev/urandom`, which didn't exist in the guest, so every
  `random_get` failed, and wasi-libc's `getentropy`/`arc4random` with it. Fix:
  `LIBUKRANDOM_DEVFS` (Unikraft's CSPRNG as `/dev/urandom`) and devfs mounted at `/dev`. Test:
  `random`. The CSPRNG seed comes from the device tree (item 3), so it's only as good as the host's.
- **N7. `memory.grow` always failed.** The Linux-derived `WASM_HAVE_MREMAP=1` makes WAMR call
  `mremap()`. Unikraft's `ukmmap` implements it as a stub that **returns 0, i.e. "success" at
  address NULL**, and WAMR then gives up. Any module whose memory grows (most `malloc` users) would
  fail. Fix: `WASM_HAVE_MREMAP=0` plus WAMR's portable fallback (`common/memory/mremap.c`). Test: `grow`.
- **N8. No page protection in the guest.** `posix-mmap` needs paging (`LIBUKVMEM`), which is off, so
  `mmap` is `ukmmap`, plain heap memory. There's no guard page below thread stacks, and `mprotect`
  can't enforce anything. WAMR's software checks are the only defence.
  - The 64 KiB stack reserve (N3) is meant to cover host code that runs below WAMR's last check.
    That's expected, **not measured**: the tight-bound test proves the check is wired to this
    function, not that 64 KiB is enough. Measure peak use (`native_stack_top_min`) before relying on it.
  - Linear-memory bounds are software checks (tests `oob*`).
  - For the ADR and M3: enabling `LIBUKVMEM` would bring guard pages and real `mprotect`, at some
    cost (measure on the Pi).
- **N9. Build hygiene.** The app builds WAMR without `-Werror`, with a few `-Wno-*`, and gets 3 warnings
  from WAMR files, plus ~16,000 from Unikraft's own syscall-shim headers ("Ignoring legacy system call").
  That's fine for a spike. The product build must meet CLAUDE.md's `-Werror` rule for our own code.

- **N10. No W^X in the guest** (`wx/`, for ADR 0003). The boot page tables map the first GiB of
  RAM read-write-execute, and without paging nothing remaps it. A probe kernel runs code written to
  `malloc`, `mmap(RW)` and `mmap(RWX)` memory, patches its own `.text` and writes `.rodata`.
  - Paging alone (`LIBUKVMEM`, `LIBPOSIX_MMAP`) blocks everything except running code from
    `mmap(RWX)`. Adding `ENFORCE_W_XOR_X` (`SCTLR_EL1.WXN`) blocks that too. RW → `mprotect` → RX
    still runs in every configuration.
  - Blocked writes to `.text`/`.rodata` are clean permission faults (`ESR 0x9600004f`). A blocked
    execute from heap memory is **misclassified** by Unikraft's arm64 fault handler (ISV bit used
    to detect an execute), and stops only on an assertion in `vma_anon.c:39`. With assertions off
    the behaviour is untested. Candidate upstream report, on hold.
  - TCG only so far; the Pi hasn't run the probes.
  - With paging on, the WAMR behaviour tests pass 10/11. `grow` crashes in WAMR's `mremap` fallback
    (`os_mremap_slow` → `memcpy`) instead of being refused: probably lazily backed pages running
    out, not root-caused yet (#24).
  - Image: 1,552,144 B with paging, against 1,490,704 B.

  ```bash
  design/research/m1-spike/wx/wx.sh <finished native.sh work dir>   # results in <dir>/wx/
  ```
  Output of the 2026-12-17 run: `wx/results.txt`.

### What this means for the ADRs

- The native port is small: two files of our own plus build glue, and WAMR unmodified. Its guest
  carries no ELF loader and no Linux process emulation.
- Porting risk is in **silent** platform mismatches (N3, N6, N7): each one compiled and booted fine,
  and was found only by a guard or a behaviour test. The product build needs those tests (`tests/security/`).
- **Under KVM on the Pi 4, the same image passes the same 11 tests** (`m1-native` workflow, run
  49944855032, 2026-12-17: `-machine virt,gic-version=2 -accel kvm -cpu host`, QEMU 8.2.2 on the
  runner). Outputs match TCG line for line, including `grow` refused after 48 MiB in a 256 MiB guest.
  The image was built on GitHub's arm64 runner and booted on the Pi unchanged.
- Next: the measurements, on the Pi only (#16, #17). TCG says nothing about speed.
