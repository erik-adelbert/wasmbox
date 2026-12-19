# ADR 0009: AOT as a product execution mode

- Status: proposed
- Date: 2026-12-19
- Deciders: Erika
- Evidence: the spike, #111 (`design/research/aot-spike/`, PRs #112–#116);
  `bench/results/m2-cpu-20261219T054134Z-0be6b5cc525f.json` (the Pi under KVM);
  `bench/README.md`, "M2: AOT, the spike".
- Relation to ADR 0003: decision 3 allowed AOT with W^X, checked `mprotect` results, and
  `wamrc` "covered by the threat model as trusted code". The spike meets the first two. The
  third needs a written guest threat model, which doesn't exist yet: writing it is a
  precondition of implementing this ADR (decision 9).

## Context

ADR 0003 deferred AOT until the Pi showed the interpreter's cost dominating. The M2 baselines
showed the interpreter about 22× slower than wasmtime on `cpu_work`. Erika asked to try AOT
(#111), and decided that `wamrc` runs on the host that runs the CLI, contained, with a cache.

The spike produced three results.
- **An `aot` kernel:** the product plus WAMR's AOT runtime. WAMR's loader is patched for W^X.
  - code is mapped RW and becomes RX only after relocation;
  - the `mprotect` results are checked;
  - XIP files are refused, and so are files without a relocation section;
  - the guest's `os_mprotect` grants RX, never W and X together.
- **Under TCG,** 16 of 17 behaviour tests, AOT-compiled, behave as they do interpreted. The
  17th traps differently, but safely.
- **On the Pi,** `cpu_work` at 2000 rounds takes 0.191 s AOT, against 4.085 s interpreted:
  21×, comparable to wasmtime within the noise of a cross-run ratio. The AOT runtime doesn't
  measurably slow the interpreter. Loading a 67 KB `.aot` costs nothing visible, at a
  resolution of 10–20 ms, through the test-only `--input-disk` path.

**What changes for security.** Interpreted, a module's code is data that WAMR's C code reads.
AOT-compiled, it is native code at EL1, in the guest's single address space. A malicious or
miscompiled `.aot` can do anything the guest kernel can:
- clear `WXN`, rewrite page tables, call Unikraft's `mprotect` directly;
- bypass WASI grants, the output cap and the import allowlist;
- drive the VM boundary directly: arbitrary virtio-mmio descriptor chains to QEMU, HVC and
  PSCI calls to KVM, cache maintenance, the counters, and precise speculative gadgets on the
  A72 (Spectre v2 and BHB, SSB).

Interpreted wasm reaches none of that without first exploiting WAMR. The VM boundary's code is
unchanged, but it now faces the module directly, so QEMU's seccomp (`-sandbox on`) and a uid
per slot (ADR 0006, M3) matter more. Nothing inside the guest binds AOT code. W^X and the
loader patch constrain bugs in WAMR's C code, never the module's own code. That is acceptable
only because each guest is single-use (ADR 0006): nothing outlives an AOT run.

What keeps a module inside its linear memory is then the code `wamrc` and LLVM emitted: the
bounds, stack and indirect-call checks.

## Decision (proposed)

1. **AOT is opt-in, per run:** `wasmbox run --aot`, or a pool started with `--aot`. The
   interpreter stays the default until the compile cost (below) is measured and Erika decides
   otherwise.
2. **Two kernels.**
   - **The product kernel stays as it is:** no AOT loader, and M1's rule that no mapping ever
     becomes executable.
   - **AOT runs boot the `aot` kernel.** It loads only an `.aot`, and only when the input
     header says the run is AOT. It refuses wasm, and it refuses fuel (WAMR meters only the
     interpreter).
   - **The pool** matches the kernel, as it matches the accelerator and THP: an `--aot` pool
     serves only `--aot` runs.
   - **Why two:** interpreted runs then contain neither the AOT loader nor any path that grants
     execute. This holds even against a bug that hijacks control flow; a gate inside one
     kernel would not.
3. **The header's AOT mark.** It is a version 3 input header (`unikernel/host/wbio.py`) with an
   `aot` field in the parameter block. Today's kernels refuse version 3, so they fail closed,
   as they already do on non-zero flags and reserved bytes. The aot kernel refuses anything
   older.
4. **The CLI only ever takes wasm, and nothing else reaches an AOT guest.**
   - The CLI refuses anything without the wasm magic. It produces the `.aot` itself, from the
     cache or by running `wamrc`.
   - **`--input-disk` leaves the product CLI.** It boots a disk as is, and with an AOT mark it
     would run native code from the user at EL1. The security tests and the bench get it from
     a test-only entry point that refuses an AOT mark outside test kernels.
   - **Same-uid processes are trusted.** Any process with the user's uid can already write
     pool slot disks (the pool hands `in.img` to any same-uid client) and the user's files. The
     threat model says so. What must not become a writer is the module itself.
   - **So grants must not cover WasmBox's own state.** The CLI refuses a `:rw` grant (ADR 0007)
     that contains or equals the AOT cache, the kernels or the pool's root. A
     `--dir ~/.cache:rw` would otherwise let any module, even an interpreted one, plant EL1
     code for later runs.
   - **No MAC on the disk**, while those two rules hold. A MAC becomes necessary if disks are
     ever built by a less-trusted party, for example a remote client of the pool.
5. **`wamrc` is pinned, and its flags are fixed.**
   - It is built from the pinned WAMR commit (with the loader patch) and LLVM 19 pinned by
     version, and shipped as an image recorded by digest.
   - It runs with `--target=aarch64v8 --cpu=cortex-a72 --bounds-checks=1
     --stack-bounds-checks=1 --disable-simd`. Neither the user nor the module can change the
     flags.
   - The CPU is pinned along with the kernel. The kernel build refuses LSE atomics, which hang
     the Pi; every `.aot` is checked for them before it's cached.
6. **`wamrc` runs contained.** It parses hostile wasm with LLVM and WAMR's loader. So it gets:
   - no network, a separate uid or user namespace, and seccomp;
   - a wall-clock timeout, and a cgroup cap on memory, CPU and pids;
   - the module read-only;
   - write access only to a fresh scratch directory (`wamrc` writes a temporary object file
     there), capped in size: a tmpfs with a size limit, or `RLIMIT_FSIZE`.

   A failure or a timeout fails the run with a host error. There is no fallback to the
   interpreter, so a run's mode never depends on the module.

   The CLI treats the output as hostile:
   - it opens it with `O_NOFOLLOW` and requires a regular file below a size bound;
   - it copies it out of the scratch directory, rather than renaming it.
7. **A cache, per user, written only by the CLI.**
   - **The key** is the sha256 of:
     - the module;
     - the `wamrc` image digest, which covers the binary and `libLLVM`;
     - the flags, the target and the CPU.
   - **The directory** is owned by the user with mode 0700. The CLI checks it as the pool
     checks its root (owner and mode, not only "no group or other write").
   - **Inserts:** the CLI inserts an entry atomically (write, then rename) after a successful
     compile and the LSE check. It records the output's sha256 in the entry's metadata, and
     re-checks it on read.

   Concurrent compiles of one key race harmlessly: the last rename wins with identical
   content. The cache is bounded in size, and the least recently used entry is evicted first.

   **What this protects against.** A `wamrc` compromised while compiling one module can write
   only its scratch directory, so it can't plant code under another module's key. The re-check
   catches corruption, not a same-uid writer (decision 4). A module that compromises `wamrc`
   poisons only its own key, in its own user's cache: later runs of that same wasm get the code
   the attacker chose. That is no more than that module could already do, at EL1, in any run.
8. **Sealed exec, in the aot kernel, is hygiene, not a defense against code reuse.**
   - Execute is granted once per load, only to a range wholly inside a mapping `os_mmap` made
     during the load.
   - `os_mmap` with `MAP_FIXED` over that range is refused, as is `os_munmap` of it, until the
     guest exits.

   This stops WAMR bugs that don't hijack control flow from creating more executable memory. It
   doesn't stop ROP, which can call `mprotect` or the VMA layer directly; it doesn't constrain
   the AOT code either. Moving the seal into Unikraft's VMA layer would be stronger. That stays
   open.
9. **Before implementation:**
   - a written guest threat model, covering:
     - the AOT trust base (LLVM, `wamrc`, the image);
     - same-uid trust;
     - the EL1 exposure of the VM boundary;
     - speculation;
   - the assertions stay on in the aot kernel, as in the product (M1 gap 1: an execute fault is
     stopped only by an assertion).
10. **Tests** (`tests/security/aot/`, a harness PR), under TCG and KVM:
   - **The CLI:**
     - refuses an `.aot` as input;
     - refuses `--aot --fuel`;
     - refuses a `:rw` grant over the cache, the kernels or the pool root;
     - refuses a cache directory with the wrong owner or mode;
     - ignores and recompiles a cache entry whose bytes don't match the recorded hash;
     - fails the run when `wamrc` hangs, runs out of memory, writes past its cap, or tries the
       network.
   - **The aot kernel:**
     - refuses wasm, an unmarked `.aot`, and a header with fuel;
     - refuses XIP and relocation-less files;
     - never grants W and X together;
     - refuses a second RX grant, RX outside a load mapping, and `MAP_FIXED` or `munmap` over
       sealed code.
   - **The product kernel** refuses a version 3 header.
   - **The loader's separate path:** a test kernel that refuses the merged mapping forces it,
     because the spike only read that path in review.
   - **The `.aot` itself** contains no LSE atomics.
   - **Pooled AOT runs** behave like cold ones.

## Before AOT could become the default

- **The compile cost on the Pi:** `wamrc`'s time and peak memory, for `cpu_work` and for a
  large module. A cold first run pays it; the cache pays it once per module and toolchain.
- **Cold start with a large `.aot`:** loading and relocating it in the guest.
- **What `--bounds-checks=1` costs:** WasmBox has no guard pages, so every memory access is
  checked explicitly. `cpu_work`'s numbers already include that cost.

## Consequences

- **The trusted base grows by LLVM's code generation and `wamrc`.** A bug there that drops a
  check gives the module the guest kernel, and direct access to QEMU's devices. It doesn't
  give the module the host, unless QEMU or KVM has a bug as well.
- **The host ships the `wamrc` image** (LLVM 19's library, about 100 MB), pinned and checked
  like the kernels.
- **A per-module compile** runs on the host, in its own cgroup, outside the run's CPU limit
  (ADR 0005). Its time is reported separately in the result.
- **Two kernels to build, test and pin.** The pool keeps a slot set per kernel.
- **WAMR bumps** carry the loader patch forward; a patch that fails to apply fails the build.
  `gen-wamr-sources.sh --check --aot` catches source-list drift once #114 adds it to
  `make check`.

## Alternatives

- **One kernel, AOT gated per run by the header.** One slot set for the pool. But the gate (a
  flag in writable memory) and the AOT loader would be in every interpreted run. A bug that
  hijacks control flow could call `mprotect` directly. Rejected for decision 2.
- **Pre-compiled, signed `.aot` files from the user.** No host compile. But the guest would
  trust a signature over native code it can't check, and the flags can't be verified from the
  file. Possible later, not planned (Erika, #111).
- **`wamrc` on the developer's Mac.** The same trust question as signed files, plus a toolchain
  per platform. Rejected (Erika, #111).
- **`wamrc` inside the guest.** LLVM in the sandbox, and memory that must be writable, then
  executable: the case ADR 0003 decision 2 excludes.
- **`wamrc` in its own microVM** (QEMU and KVM are already on the host). A stronger box for
  LLVM parsing hostile input than a uid, namespace and seccomp, at the cost of a boot per
  compile. A candidate if the compile's containment proves weak; the cache amortises the boot.
- **No persistent cache.** It removes cache poisoning entirely, at the cost of a compile on
  every run. It remains the fallback if the cache's rules (decision 7) prove hard to hold.
- **A MAC on the input disk**, or a cache addressed by a host-keyed HMAC. It adds nothing while
  same-uid processes are trusted and the module can't write WasmBox's state (decision 4).
  It becomes necessary when a less-trusted party builds disks or shares the cache.
- **Wasmtime instead of WAMR for compiled code.** Cranelift compiles faster than LLVM. But it
  would put a second runtime in the guest, with its own Unikraft port: out of scope (ADR 0002).
