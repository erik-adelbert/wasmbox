# M1 spike: Unikraft + WAMR "hello" (#13)

Status: **day 1 (approach 1, elfloader) done, 2026-12-17.** `hello from wasm` is printed by
unmodified WAMR running on Unikraft, arm64, QEMU TCG, `-cpu cortex-a72` (the Pi 4's CPU).
The exit path still crashes after the output. Approach 2 (native port) not started.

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
| WASI SDK | `wasi-sdk-35.0-arm64-linux.tar.gz`, sha256 `9f80f1cf1a9fcbcd205a9ac1f0a73b3e979b1f21a91838969429a4fd6401c76d` (matches GitHub's published digest) | github.com/WebAssembly/wasi-sdk |
| Build image | `debian:trixie-slim@sha256:8aa5a7bf…b35b44a0` (same as the devcontainer) | Docker Hub |
| Toolchain | gcc-14 14.2.0-19, musl-tools 1.2.5-3.1~deb13u1, qemu-system-arm 1:10.0.13+ds-0+deb13u1, cmake 3.31.6-2 | Debian trixie |

Git commits pin the sources. The Debian packages are pinned by the image digest plus the
versions above. The product build (#15) must pin them explicitly.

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

- Approach 2, the native port (time-boxed to about 3 days): WAMR as a Unikraft library over musl,
  interpreter only, no threads, software bounds checks. It avoids items 8–11 by construction,
  since there is no ELF loader or Linux process model, and the platform layer gives WAMR its stack
  boundary directly.
- Approach 1 stays as the reference point. Its exit crash is only worth another day if the native
  port stalls.
- Upstream reports for items 2, 4 and 5: **not yet** (Erika, 2026-12-17). They would come from his
  GitHub account; ask again only with new reasons.
