# ADR 0009: AOT as a product execution mode

- Status: proposed
- Date: 2026-12-19
- Deciders: Erika
- Evidence: the spike, #111 (`design/research/aot-spike/`, PRs #112–#116);
  `bench/results/m2-cpu-20261219T054134Z-0be6b5cc525f.json` (the Pi under KVM);
  `bench/README.md`, "M2: AOT, the spike".
- Supersedes: nothing. It meets the conditions ADR 0003 decision 3 set for AOT.

## Context

ADR 0003 deferred AOT until the Pi showed the interpreter's cost dominating. It set three
conditions: W^X on in the guest, WAMR's `mprotect` results checked, and `wamrc` pinned and
treated as trusted code. The M2 baselines showed the interpreter about 22× slower than
wasmtime on `cpu_work`. Erika asked to try AOT (#111) and decided that `wamrc` runs on the
host that runs the CLI, contained, with a cache.

The spike gave:
- **an `aot` kernel**, the product plus WAMR's AOT runtime. WAMR's loader is patched for W^X:
  code is mapped RW and becomes RX only after relocation; `mprotect` results are checked;
  XIP files and files without a relocation section are refused. The guest's `os_mprotect`
  grants RX, never W and X together;
- **under TCG,** 16 of 17 behaviour tests AOT-compiled behave as interpreted (the 17th
  traps differently, safely);
- **on the Pi,** `cpu_work` at 2000 rounds takes 0.191 s AOT against 4.085 s interpreted:
  21×, comparable to wasmtime. The AOT runtime doesn't measurably slow the interpreter, and
  loading a 67 KB `.aot` costs nothing visible.

AOT changes the guest's trusted base. Interpreted, a module's code is data that WAMR's C
code reads. AOT-compiled, it is native code running at EL1 in the guest's single address
space. A malicious or miscompiled `.aot` can do anything the guest kernel can: clear `WXN`,
edit page tables, drive virtio, bypass WASI grants, the output cap and the import allowlist.
W^X constrains bugs in WAMR's C code, never the AOT code itself. What keeps the module inside
its linear memory is then the code `wamrc` and LLVM emitted: the bounds, stack and
indirect-call checks. The VM boundary, QEMU and KVM, is unchanged and remains the isolation
that matters.

## Decision (proposed)

1. **AOT is opt-in, per run:** `wasmbox run --aot`, and a pool started with `--aot`. The
   interpreter stays the default until the compile cost (below) is measured and Erika
   decides otherwise.
2. **The CLI only ever takes wasm.** It still refuses anything without the wasm magic, so a
   user can't hand it an `.aot`. It produces the `.aot` itself: from the cache, or by
   running `wamrc`. Provenance is enforced here, at the boundary between the untrusted
   module and the trusted host. No MAC on the input disk: every process that can write a
   disk (the CLI, the pool's clients through a user-only socket directory) is the same user
   as the one that compiles.
3. **`wamrc` is pinned and its flags are fixed.** It is built from the pinned WAMR commit and
   LLVM pinned by version, recorded by checksum, and run with
   `--target=aarch64v8 --cpu=cortex-a72 --bounds-checks=1 --stack-bounds-checks=1
   --disable-simd`. Neither the user nor the module can change the flags. The CPU is pinned
   with the kernel's: the kernel build refuses LSE atomics, which hang the Pi, and the `.aot`
   must not use them either (a test checks).
4. **`wamrc` runs contained.** It parses hostile wasm with LLVM 19 and WAMR's loader, so:
   - no network, its own process, a wall-clock timeout and a cgroup cap on memory and CPU;
   - the module read-only, write access only to a fresh output file;
   - on Linux, a separate uid or user namespace and a seccomp filter where available;
   - a failure or timeout fails the run with a host error; there is no fallback to the
     interpreter, so a run's mode never depends on the module.
5. **The cache is written only by trusted code.** The key is the sha256 of:
   - the module;
   - the `wamrc` binary;
   - the flags, the target and the CPU;
   - the WAMR patch set.

   The CLI computes the key, and inserts the entry only after a successful compile, written
   atomically into a directory only the user can write (mode 0700, checked like the pool's
   socket directory). An entry records its key and is re-checked on read. A `wamrc`
   compromised while compiling one module can write only its own output file, so it can't
   plant code under another module's key.
6. **One product kernel, AOT gated per run.** The product kernel gains WAMR's AOT runtime.
   The input header gets an `aot` flag, set only by the CLI:
   - the guest loads an `.aot` only when the flag is set, and refuses wasm when it is set;
   - `os_mprotect` grants execute only while loading a run flagged `aot`. An interpreted
     run keeps M1's rule: no mapping ever becomes executable;
   - **sealed exec:** execute is granted once, to a range the loader mapped for that module,
     which never becomes writable again. This is defense in depth against code reuse:
     the A72 has neither BTI nor pointer authentication (ADR 0003).
7. **Refused combinations:** `--aot` with `--fuel` (WAMR meters only the interpreter); XIP
   files and files without a relocation section (the patched loader, already in place).
8. **Tests** (`tests/security/aot/`, a harness PR) show, under TCG and KVM:
   - the CLI refuses an `.aot` as input;
   - the guest refuses an `.aot` without the flag, and wasm with it;
   - XIP and relocation-less files are refused;
   - `--aot --fuel` is refused;
   - an interpreted run can't make a mapping executable;
   - no load asks for W and X together, and the `aotdeny` kernel's refusal fails the load
     cleanly;
   - a cache entry whose content doesn't match its key is ignored and recompiled;
   - a `wamrc` that hangs or runs out of memory fails the run;
   - the `.aot` contains no LSE atomics.

## Before AOT could become the default

- **The compile cost on the Pi:** `wamrc`'s time and peak memory for `cpu_work` and for a
  large module. A cold first run pays it; the cache pays it once per module and toolchain.
- **Cold start with a large `.aot`:** loading and relocating it inside the guest.
- **What `--bounds-checks=1` costs:** WasmBox has no guard-page bounds checking, so every
  memory access is checked explicitly. `cpu_work` already includes this cost.

## Consequences

- **The trusted base grows by LLVM's code generation and `wamrc`.** A bug there that drops a
  bounds check gives the module the guest kernel, though not the host: the VM boundary is
  the same. WasmBox has no written threat model for the guest yet (ADR 0001's
  covers the harness). One should come with this ADR's implementation and state it.
- **The host ships `wamrc` and LLVM 19's library** (about 100 MB), pinned and checked like
  the kernels. The CLI's footprint changes from Python plus QEMU.
- **A per-module compile** runs on the host's CPU, in its own cgroup, outside the run's CPU
  limit (ADR 0005), and its time is reported separately in the result.
- **The pool** gains a mode to match, like the accelerator and THP. An `--aot` pool serves
  only `--aot` runs, unless decision 6 lets one kernel serve both, which only the header
  flag decides.
- **WAMR bumps** carry the loader patch forward. `gen-wamr-sources.sh --check --aot` (added to
  `make check` by #114) catches source-list drift; the patch failing to apply fails the
  build.

## Alternatives

- **Pre-compiled, signed `.aot` files from the user.** No host compile, but the guest would
  trust a signature over native code it can't check. The signer becomes the trust root, and
  the flags can't be verified from the file. Possible later, not planned (Erika, #111).
- **`wamrc` on the developer's Mac.** The same trust question as signed files, and a toolchain
  per platform. Rejected (Erika, #111).
- **`wamrc` inside the guest.** LLVM in the sandbox, and memory that must be writable then
  executable: the case ADR 0003 decision 2 excludes.
- **Two kernels, interpreter and AOT.** Interpreted runs would not even contain the AOT loader,
  but the pool would need a slot set per kernel. Decision 6's flag keeps the loader
  unreachable, and execute unobtainable, for interpreted runs on a single kernel. If Erika
  prefers the stricter split, the `aot` build variant already exists.
- **A MAC on the input disk** binding the `.aot` to the host. It would add nothing while every
  writer of the disk is the compiling user (decision 2). It becomes necessary if disks are
  ever built by a less-trusted party, for example a remote client of the pool.
- **Wasmtime instead of WAMR for compiled code.** Faster to compile, Cranelift rather than LLVM,
  but a second runtime in the guest, with its own port to Unikraft: out of scope (ADR 0002).
