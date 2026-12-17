# ADR 0002: Embed WAMR as a native Unikraft application

- Status: accepted
- Date: 2026-12-17
- Deciders: Erika
- Evidence: `design/research/m1-spike/` (#13)

## Context

M1 needs a Unikraft unikernel that runs a WASI module with WAMR, on arm64 (Pi 4, Cortex-A72).
Nothing ready-made exists: `unikraft/lib-wamr` pins a 2019 WAMR, and WAMR has no Unikraft platform
port. The spike built two approaches under QEMU TCG with `-cpu cortex-a72`:

1. **Binary compatibility (elfloader).** Unmodified `iwasm`, a static-pie Linux binary, runs on
   Unikraft's ELF loader and Linux syscall emulation.
2. **Native port.** WAMR's sources compiled into a Unikraft application over Unikraft's musl,
   with a small platform shim and a `main.c` that loads the module.

| | Elfloader | Native |
|---|---|---|
| `hello from wasm` | yes | yes |
| Clean exit, exit code returned | no: crash on exit (glibc: jump to 0; musl: scheduler crash in Unikraft) | yes |
| musl build | fails: false "native stack overflow" (no `mremap`) | works |
| Behaviour tests (out-of-bounds stores incl. edge and 32-bit wrap, recursion, memory growth, `random_get`, no file access, native stack check) | not run | 11/11 pass |
| Guest code beyond WAMR | ELF loader, Linux syscall shim, process emulation, VFS | syscall shim (used by musl), VFS, ramfs |
| Our own code | build config, relink step | `main.c`, `uk_platform.c` (~100 lines), build glue |
| Image | 747,728 B kernel + 335,120 B (musl) or 1,127,816 B (glibc) `iwasm` | 1,490,704 B, one image |

## Decision

Embed WAMR as a **native Unikraft application** (approach 2) for M1 and the product build:
WAMR's sources at a pinned release, unmodified; Unikraft's musl; a platform shim in our tree
(`uk_platform.c`); our own `main.c` as the only entry point. The elfloader stays a research
reference only.

## Consequences

- **Smaller trusted base in the guest:** no ELF loader and no Linux process emulation. The guest
  runs one program we wrote.
- **We own the integration glue.** Each WAMR upgrade regenerates `wamr-sources.uk` from WAMR's CMake
  and rechecks the platform functions we replace. WAMR itself stays unmodified.
- **WAMR's build macros describe Linux; Unikraft is not Linux.** Three mismatches compiled, booted,
  and failed silently (spike N3, N6, N7):
  - WAMR's native stack check was off;
  - `random_get` was broken;
  - `memory.grow` was always refused.

  Rules:
  - every platform function WAMR's POSIX layer guards with `__linux__` gets an explicit Unikraft
    implementation or a documented reason it's not needed;
  - `main.c` refuses to run without a native stack bound;
  - a test proves the stack check is live;
  - every override of a WAMR macro or platform function comes with a behaviour test.
- **musl comes from `www.musl-libc.org`**, which the build containers can't reach through the
  sandbox proxy. It's fetched on the host and checked against a pinned sha256. The product build
  should also check the upstream GPG signature.
- **No page protection in the guest** (spike N8): without `LIBUKVMEM`, `mmap` is heap memory,
  there is no guard page under stacks, and `mprotect` enforces nothing. WAMR's software bounds checks
  are the only defence, plus a 64 KiB stack reserve (not yet measured to be enough). Enabling `LIBUKVMEM` is an M3 question, to be
  measured on the Pi.
- **CPU time is unbounded inside the guest**: a looping module runs until the host kills the VM.
  The host must enforce a timeout (M3).
- **No stack canaries** while `LIBUKSP` is off (Unikraft then adds `-fno-stack-protector`). WASM
  isolation doesn't depend on canaries, but WAMR's C code would benefit: enable and measure in M3.
- **To do in the product build (#15):** compile out WASI sockets (`posix_socket.c`); boot the
  same image on the Pi under KVM (`gic-version=2`); measure there only (#16, #17).

## Alternatives considered

- **Elfloader with glibc or musl `iwasm`.** Rejected: unstable exit paths in Unikraft 0.21's
  process emulation, a missing `mremap` for musl, and a larger in-guest surface. Each fix would land in
  Unikraft's Linux compatibility layer, not in our code.
- **Revive `unikraft/lib-wamr`.** Rejected: it would mean redoing the port against a 2019 WAMR,
  and upstreaming changes to a dormant repo. Our app can become a `lib-wamr` contribution later,
  if Erika wants.
