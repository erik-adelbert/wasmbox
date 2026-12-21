# ADR 0009: AOT as a product execution mode

- Status: accepted (Erika, 2026-12-20: "i accept adr 0009")
- Date: 2026-12-19
- Deciders: Erika
- Evidence: the spike, #111 (`design/research/aot-spike/`, PRs #112–#116);
  `bench/results/m2-cpu-20261219T054134Z-0be6b5cc525f.json` (the Pi under KVM);
  `bench/README.md`, "M2: AOT, the spike"; for #123,
  `bench/results/aot-20261219T190201Z-c2b53a701a91.json` and `design/threat-model.md`.
- Relation to ADR 0003: decision 3 allowed AOT with W^X, checked `mprotect` results, and
  `wamrc` "covered by the threat model as trusted code". The spike meets the first two. The
  third needs a written guest threat model: `design/threat-model.md` (#122), a draft awaiting
  Erika's acceptance, is a precondition of implementing this ADR (decision 9).

## Context

ADR 0003 deferred AOT until the Pi showed the interpreter's cost dominating. The M2 baselines
showed the interpreter about 22× slower than wasmtime on `cpu_work`. Erika asked to try AOT
(#111), and decided that `wamrc` runs on the host that runs the CLI, contained, with a cache.
That now applies to opt-in `--aot` only (decisions 1 and 7, amended for
#123).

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

## Decision

1. **Which runs are AOT** (amended for #123). Erika decided (2026-12-19, after the Pi
   measurements below and the threat model) the first two points and the last; the rest are
   proposals.
   - **A blessed runtime is AOT by default.** When the wasm given to the CLI is, byte for byte,
     a runtime pinned in the blessed list (decision 11), the run boots that runtime's pinned
     `.aot`. CPython and QuickJS are the first two.
   - **Any other wasm is interpreted by default.** AOT for it is opt-in, per run:
     `wasmbox run --aot`, or a pool started with `--aot`. It is compiled as decisions 5 and 6
     describe.
   - **`--interp` forces the interpreter**, blessed or not. So does `--fuel` (WAMR
     meters only the interpreter); `--aot --fuel` and `--aot --interp` are refused. `--aot` on a
     blessed wasm uses the blessed `.aot`: it is what `--aot` would compile, already pinned.
   - **The mode is in the result:** `interp`, `aot-blessed` or `aot`. A run's mode
     now depends on the module's exact digest, never on anything the module does: decision 6's
     rule that a failed compile never falls back to the interpreter stands.
   - **Later:** interpreting a first run while the module compiles in the background, then
     running AOT next time. Whether that uses a compile budget or a cache is decided then.
2. **Two kernels.**
   - **The product kernel stays as it is:** no AOT loader, and M1's rule that no mapping ever
     becomes executable.
   - **AOT runs boot the `aot` kernel.** It loads only an `.aot`, and only when the input
     header says the run is AOT. It refuses wasm, and it refuses fuel (WAMR meters only the
     interpreter).
   - **The pool** matches the kernel, as it matches the accelerator and THP: an `--aot` pool
     serves only `--aot` runs. **Blessed runs don't use the pool: they run cold** (Erika,
     2026-12-19). *Later:* if a pattern shows (an agent running Python again and again), a
     blessed runtime could be promoted into the pool.
   - (With the fuel kernel, ADR 0005, that makes three kernels: product, fuel, aot.)
   - **Why two:** interpreted runs then contain neither the AOT loader nor any path that grants
     execute. This holds even against a bug that hijacks control flow; a gate inside one
     kernel would not.
3. **The header's AOT mark.** It is a version 3 input header (`unikernel/host/wbio.py`) with an
   `aot` field in the parameter block. Today's kernels refuse version 3, so they fail closed,
   as they already do on non-zero flags and reserved bytes. The aot kernel refuses anything
   older.
4. **The CLI only ever takes wasm, and only `.aot` files it produced or pinned reach an AOT
   guest.**
   - The CLI refuses anything without the wasm magic. The `.aot` is either a blessed one
     (decision 11), checked against the list, or one it compiles itself with `wamrc`.
   - **`--input-disk` leaves the product CLI.** It boots a disk as is, and with an AOT mark it
     would run native code from the user at EL1. The security tests and the bench get it from
     a test-only entry point that refuses an AOT mark outside test kernels.
   - **Same-uid processes are trusted.** Any process with the user's uid can already write
     pool slot disks (the pool hands `in.img` to any same-uid client) and the user's files. The
     threat model says so. What must not become a writer is the module itself.
   - **So grants must not cover WasmBox's own state.** The CLI refuses a `:rw` grant (ADR 0007)
     that overlaps, in either direction, the AOT cache, the kernels, the blessed `.aot` files,
     the blessed list if it is installed as a file, or the pool's root, comparing real paths
     on both sides so a symlink can't slip a grant past. A
     `--dir ~/.cache:rw` would otherwise let any module, even an interpreted one, plant EL1
     code for later runs. Built for the state that exists today (#134: the CLI's code and
     bytecode cache, the work directories, the kernels, the pool; threat model G3 lists what's
     left); the cache and the blessed files join it when they are built.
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
6. **`wamrc` runs contained.** It parses hostile wasm with LLVM and WAMR's loader. So it gets
   the following, which needs no root (Erika decided, 2026-12-20, after checking the Pi).
   - **A jail built as QEMU's is** (#135, `unikernel/host/wbjail.py`; threat model §2 L4):
     Landlock and seccomp, no network, no Unix socket connects, no ptrace, no changes to the
     user's files' metadata. A host without Landlock fails the compile. What the jail leaves
     is threat model G2's.
     - `wamrc` gets its own allowlist: execute on the `wamrc` binary and `libLLVM`, extracted
       from the pinned image (decision 5) and run directly, not through a container runtime
       (the jail blocks the Docker socket, and rootless Podman needs a user namespace); no
       devices;
     - the module read-only;
     - write on two files only, which the CLI creates empty beforehand: no right to create
       files. They are the output, and LLVM's stack-usage report, which
       `--stack-bounds-checks=1` needs and `wamrc` reads back (given with `--stack-usage`).
       Without that flag, `wamrc` would create the report as a temporary file in its working
       directory. (Corrected in #147, with Erika's agreement, 2026-12-20: the `strace` of
       2026-12-20 had seen one `openat` for writing, the `-o` output; the jailed compile
       showed the report's.) A compile writes nothing else.
   - **`RLIMIT_FSIZE`** caps the output's size. A size-limited tmpfs would need root or a user
     namespace.
   - **A wall-clock timeout; rlimits on memory and CPU; a cgroup cap on memory, CPU and pids
     where one is delegated.** Today only the pool has a delegated cgroup (threat model G12).
   - **A separate uid or user namespace where the host gives one without root setup.** The Pi
     doesn't: a separate uid needs root, and Ubuntu 24.04 strips an unprivileged user
     namespace's capabilities unless an AppArmor profile allows it
     (`kernel.apparmor_restrict_unprivileged_userns = 1` on the Pi, 2026-12-20). Root setup is
     G2 tier 2's, deferred to M3.

   A failure or a timeout fails the run with a host error. There is no fallback to the
   interpreter, so a run's mode never depends on anything the module does.

   The CLI treats the output as hostile:
   - it opens it with `O_NOFOLLOW` and requires a regular file below a size bound;
   - it copies it into the cache, rather than renaming it.
7. **A cache, per user, written only by the CLI.** Opt-in `--aot` runs use it now (Erika,
   2026-12-19), before the background compile (decision 1) is decided; whether that one adds
   a compile budget is decided with it.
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
   only its own output file, so it can't plant code under another module's key. The re-check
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

   **Before blessed runtimes are AOT by default** (Erika, 2026-12-19): QEMU is contained
   without root, the threat model's G2 tier 1 (#135): Landlock and our own seccomp filter,
   so an escaped QEMU can't reach the user's files, the network or Unix sockets. And grants
   over WasmBox's state are refused (G3, #134).
10. **Tests** (`tests/security/aot/`, a harness PR), under TCG and KVM:
   - **The CLI:**
     - refuses an `.aot` as input;
     - refuses `--aot --fuel`;
     - boots a blessed `.aot` only for a byte-identical wasm, and reports `aot-blessed`; a wasm
       differing by one byte runs interpreted;
     - refuses to boot a blessed `.aot` whose sha256 differs from the list;
     - runs a blessed wasm interpreted with `--interp` or `--fuel`, and does whatever is decided
       for `--aot` on a blessed wasm, `--aot --interp` and `--aot --fuel`;
     - never boots the aot kernel for any other wasm without `--aot`;
     - reports the mode for all three modes;
     - runs a blessed run cold even when a pool is running;
     - refuses a blessed `.aot` that is a symlink or not a regular file, and checks the digest
       of the bytes it packs, not of the file's path or stat;
     - refuses a `:rw` grant overlapping the cache, the kernels, the blessed `.aot` files or the
       pool root, including a grant below them and symlinked paths;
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
   - **Pooled AOT runs** (`--aot` pools) behave like cold ones.
   - **Blessed runs pass the existing security suites** on the aot kernel: imports (`wasi/`),
     grants and copy-back, output framing and cap (`runio/`), `--memory` initial and grown,
     `--cpu-ms` and `--timeout` (`limits/`).
   - **An adversarial script** (a crafted CPython code object, a known crasher) ends as a trap
     or a contained failure with a framed status.
   - **The build** (not `tests/security/`): `unikernel/build.sh` refuses a blessed `.aot` whose
     sha256 differs from the list, and one with LSE atomics.

11. **Blessed runtimes are pinned and built like the kernels.**
   - **The blessed list is a file in the repository** (Erika, 2026-12-19: one per repository,
     no per-user list). It is embedded into the CLI when it is installed, rather
     than read from a writable file at run time. As built (#151, accepted by Erika,
     2026-12-21): the CLI has no install step and runs from its checkout, so it reads
     `unikernel/blessed.json` from its own code tree, a protected path that no `:rw` grant may
     reach, with the same trust as the CLI's code. Each entry names a runtime and pins:
     - its wasm, by URL and sha256 (as `bench/fetch-modules.sh` pins CPython and QuickJS);
     - its `.aot`, by sha256, and the `wamrc` build and flags that produce it (decision 5).
   - **The `.aot` is built in CI** (Erika), with the pinned `wamrc` bundle, and the build refuses
     one whose sha256 differs from the list. The list pins the bundle by its `SHA256SUMS`
     (`wamrc` and every library it loads, checked file by file before each compile), not by
     the image's digest (amended, Erika, 2026-12-20, #150): the image id doesn't reproduce
     across builds (its layers carry build times), the bundle does, byte for byte, on CI's
     runner and elsewhere (#150). The `.aot`'s own sha256 is what fixes the output.
   - **The CLI checks a blessed `.aot` before every boot, more strictly than it checks the
     kernel:** it opens it with `O_NOFOLLOW`, requires a regular file, reads it once, and
     hashes exactly the bytes it packs into the input disk, with no stat shortcut. The LSE
     check runs at build time. The wasm's digest only selects the `.aot`: the wasm isn't
     packed on the blessed path, so a wasm swapped after hashing just runs interpreted.
   - **The cost per run** (measured, #153: about 0.40 s for CPython on the Pi): every run hashes its wasm to see whether it is blessed
     (32.5 MB for CPython; a size check first spares the others), and a blessed run hashes its
     `.aot` (16 MB). The Pi's A72 has no crypto extensions.
   - **The list decides what native code runs at EL1** for a matching wasm. It should become
     a protected path (a harness PR), so that adding a runtime takes Erika's signature.
   - **Why this is not the rejected "`wamrc` on the developer's Mac" (Alternatives):** that was
     about the agent's own modules, compiled outside the CLI's control. A blessed `.aot` is one
     of a few pinned files, reproducible anywhere from pinned inputs, and checked by digest at
     every boot.
   - **What it changes for security.** On the default path LLVM never sees attacker-chosen
     wasm, and the native code is fixed, built from wasm we chose. What it doesn't remove is
     the reliance on that code's checks. A script can take control *inside* its runtime with no
     WAMR bug (CPython doesn't defend against crafted code objects or its known crashers), then
     write anywhere in linear memory and call any `call_indirect` target of a matching type.
     Containment then rests on every bounds, stack and indirect-call check in the 16 MB `.aot`
     being right, against an adaptive attacker: threat model §4's first point, applied to
     fixed code. Grants and output framing still hold, in WAMR's C code, unless such a check is
     missing. What applies only to opt-in `--aot`: attacker-shaped native code, and `wamrc`
     parsing hostile wasm.

## Measured on the Pi (#121)

`bench/README.md`, "AOT on the Pi: results": the Pi 4 under KVM, CI run 50518728405, medians.
Each work loop is one arithmetic loop; runs vary by up to 13%.

| Module | `wamrc`: time, peak RSS | Start, interpreted → AOT | Work, interpreted → AOT |
|---|---|---|---|
| `cpu_work` (170 KB) | 4.3 s, 86 MiB | 0.276 → 0.260 s | 4.165 → 0.189 s (22×) |
| QuickJS (1.6 MB) | 194 s, 705 MiB | 0.585 → 0.353 s | 16.468 → 1.000 s (16×) |
| CPython (32.5 MB) | 719 s, 3.1 GiB | 3.569 → 1.162 s | 36.281 → 2.034 s (18×) |

- **Large `.aot` files start fine:** CPython's 16 MB `.aot` starts 3× faster than the
  interpreter starts CPython, in the same guest RAM, and QEMU's peak RSS is lower (142 against
  320 MiB).
- **The compile is what rules out compiling on demand by default.** A first run of CPython would
  wait 12 minutes; for a small module run once, compiling costs more than it saves (`cpu_work`:
  4.3 s to compile, against 4.4 s interpreted). Hence blessed runtimes built ahead, and opt-in
  for the rest.
- **Still open:** what `--bounds-checks=1` costs on its own. WasmBox has no guard pages, so
  every memory access is checked explicitly; the numbers above include that cost.

## Concerns and their status

Every concern raised on this ADR and its threat model, for its acceptance. *Done* means merged,
or in a named PR; *before default* means it must land before blessed runtimes are AOT by
default; *deferred* names where it waits.

| Concern | Status |
|---|---|
| A written guest threat model (decision 9) | done: `design/threat-model.md` (#122, #127) |
| What `wamrc` costs on the Pi; large modules | done: #121, #130 (measured, decision 1 follows from it) |
| W^X in the loader; two kernels | done: the spike, #112 |
| Seccomp on cold runs (threat model G1) | done: #128 |
| Grants over WasmBox's state (G3, decision 4) | done: #134; the cache joined it (#163, `:rw` refused); the blessed files are in the work directory, already refused |
| An escaped QEMU reaches files, network, Unix sockets (G2) | tier 1 done: #137 (issue #135), tested on the Pi; tier 2 (uid or namespaces, needs root) deferred to M3 |
| `--input-disk` in the product CLI (decision 4) | done: #154 (issue #144), only the test launcher takes it; it refuses an AOT-marked disk on the aot kernel (#145), which takes nothing else (#146) |
| What `--bounds-checks=1` costs alone | done: measured on the Pi (#153, `bench/README.md`): 20–50% of the work loops, almost nothing at start, `.aot` 16–35% larger; required without guard pages |
| Hashing the wasm and the `.aot` on every run (decision 11) | measured on the Pi (#153): about 0.40 s per blessed CPython run (287 ms wasm, 113 ms `.aot`), 34 ms for QuickJS; a stat for any other module, thanks to the size check. Kept as decided (Erika, 2026-12-21, #173); a per-user match cache is the fix if M3 shows start latency matters |
| `wamrc` reproducing the same bytes across hosts and image builds | partly done (#150): the bundle (`wamrc` and every library it loads) is byte-identical built on CI's arm64 runner and on the development sandbox (arm64), and both compile QuickJS and CPython to the pinned `.aot` bytes. The image id is not reproducible (its layers carry build times), so the list pins the bundle's `SHA256SUMS`, not the image digest. An amd64 build of the image: not tried, the bundle is arm64 only |
| A script taking control inside a blessed runtime (decision 11) | accepted risk: contained by the `.aot`'s checks; tests in decision 10 |
| `wamrc`'s containment without root (decision 6) | decided (Erika, 2026-12-20): a jail built as QEMU's, with `wamrc`'s own allowlist, rlimits, and a cgroup where one is delegated; a uid or namespace needs root on the Pi (G2 tier 2, M3) |
| `wamrc` in its own microVM (Alternatives) | deferred: decided with the background compile (decision 1, *Later*; option (a) in #123), when compiles run without the caller asking, or sooner if the jail proves weak |
| Background compile; budget or cache | deferred: decision 1, *Later* (option (a) in #123) |
| Blessed runtimes in the pool | deferred: promotion if a pattern shows |
| A registry of compiled artifacts | out of scope (Erika) |
| G4–G15 (assertion-based W^X, QEMU unpinned, side channels, fuzzing, ...) | deferred: they apply to interpreted runs too; tracked in the threat model |

## Consequences

- **The trusted base grows by LLVM's code generation and `wamrc`.** A bug there that drops a
  check gives the module the guest kernel, and direct access to QEMU's devices. It doesn't
  give the module the host, unless QEMU or KVM has a bug as well.
- **The host ships the `wamrc` image** (LLVM 19's library, about 100 MB), pinned and checked
  like the kernels.
- **A per-module compile** (opt-in `--aot` only) runs on the host, in its own cgroup, outside
  the run's CPU limit (ADR 0005). Its time is reported separately in the result.
- **Blessed `.aot` files ship with the kernels:** 16 MB for CPython, 2.8 MB for QuickJS. The
  build compiles them once per toolchain change (CPython: 12 min on the Pi; much less on
  CI's arm64 runners, not yet measured).
- **Every run hashes its wasm, and a blessed run its `.aot`** (decision 11). On the Pi that is
  a stat for most modules, and about 0.40 s for a blessed CPython run (#153).
- **Another kernel to build, test and pin** (product, fuel, aot). The pool keeps a slot set per
  kernel.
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
  LLVM parsing hostile input than decision 6's Landlock and seccomp jail, at the cost of a boot per
  compile. A candidate if the compile's containment proves weak; the cache amortises the
  boot. It needs a second pinned guest (Linux with LLVM: the Unikraft image can't run
  `wamrc`), and RAM for `wamrc`'s peak (3.1 GiB for CPython, compiled in CI; opt-in modules
  are mostly small). Deferred to the background compile (concerns table).
- **No persistent cache.** It removes cache poisoning entirely, at the cost of a compile on
  every run. It remains the fallback if the cache's rules (decision 7) prove hard to hold.
- **AOT by default for every module, with a cache** (this ADR's question in #123). Rejected for
  now: on the Pi the first run of a large module waits minutes, and every default run would put
  attacker-chosen wasm through LLVM.
- **A secure registry of compiled artifacts.** Compile once, on a large machine, for every
  host, checked by signature; deterministic compiles would let anyone verify an artifact by
  rebuilding it. Out of scope (Erika, 2026-12-19); the blessed list is its smallest form.
- **A MAC on the input disk**, or a cache addressed by a host-keyed HMAC. It adds nothing while
  same-uid processes are trusted and the module can't write WasmBox's state (decision 4).
  It becomes necessary when a less-trusted party builds disks or shares the cache.
- **Wasmtime instead of WAMR for compiled code.** Cranelift compiles faster than LLVM. But it
  would put a second runtime in the guest, with its own Unikraft port: out of scope (ADR 0002).
