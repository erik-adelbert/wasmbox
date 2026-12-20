# ADR 0003: WAMR execution mode for M1

- Status: accepted. Decision 3 (AOT deferred to M2) is taken up by ADR 0009, AOT as a
  product execution mode (accepted 2026-12-20).
- Date: 2026-12-17
- Deciders: Erika
- Evidence: `design/research/m1-spike/` (#13, #14), in particular `native/` and `wx/`

## Context

WAMR 2.4.6 can run a module in five ways:
- the classic interpreter;
- the fast interpreter, which rewrites the bytecode at load time;
- fast-JIT;
- LLVM JIT;
- AOT, where `wamrc` compiles the module to native code before it is loaded.

The guest is a Unikraft 0.21 unikernel on arm64 (ADR 0002), run under KVM on a Pi 4 (Cortex-A72).

| Mode | On Unikraft arm64 today | Code generated or loaded in the guest | Trusted compiler |
|---|---|---|---|
| Fast interpreter | **works**: 11/11 behaviour tests under TCG and under KVM on the Pi (`m1-native`) | none | none |
| Classic interpreter | not built; same platform layer as the fast interpreter | none | none |
| Fast-JIT | **not available**: WAMR 2.4.6 has an x86-64 back end only (`core/iwasm/fast-jit/cg/`) | yes, at run time | WAMR's JIT, in the guest |
| LLVM JIT | not tried | yes, at run time | LLVM, in the guest |
| AOT | not tried | yes, at load time | `wamrc` (LLVM), on the host |

**W^X in the guest, measured under QEMU TCG** (`wx/wx.sh`, `wx/results.txt`; not yet run on
the Pi). A probe kernel tries six things in three configurations: the spike's, paging alone
(`LIBUKVMEM`, `LIBPOSIX_MMAP`), and paging plus `ENFORCE_W_XOR_X`:

| Probe | Spike config (no paging) | Paging alone | Paging + W^X |
|---|---|---|---|
| run code written to `mmap(RWX)` | runs | runs | blocked |
| run code written to `mmap(RW)` | runs | blocked | blocked |
| run code written to `malloc` memory | runs | blocked | blocked |
| write RW, `mprotect` to RX, run | runs | runs | runs |
| patch a function in `.text` | succeeds | blocked | blocked |
| write a `const` in `.rodata` | succeeds | blocked | blocked |

The spike's guest has **no W^X at all**. The boot page tables map the first GiB of RAM read-write-execute
(`plat/kvm/arm/qemu_bpt64.S`), and nothing remaps it when paging is off. Paging alone gives
memory regions and `mmap` areas their own permissions. `ENFORCE_W_XOR_X` also refuses writable *and*
executable mappings (`SCTLR_EL1.WXN`), and it's the only thing that stops the `mmap(RWX)` case.

A blocked write to `.text` or `.rodata` is a clean permission fault that stops the guest. A blocked
execute from heap memory is not: **Unikraft's arm64 fault handler misclassifies it**
(`lib/ukvmem/arch/arm/pagefault64.c` uses the data-abort ISV bit to detect an execute). It treats the
fault as a read of an allowed page and passes it to the anonymous-page handler. That handler stops
only because an assertion is compiled in (`vma_anon.c:39`). With assertions off, it would go on
allocating a page for an address that's already mapped (untested). This is a candidate upstream
report (on hold, Erika 2026-12-17).

With paging on, the WAMR tests pass 10/11: `grow` crashes in WAMR's `mremap` fallback
(`os_mremap_slow` → `memcpy`) instead of being refused cleanly. The kernel grows from 1,490,704 B
to 1,552,144 B.

WAMR's AOT loader maps code RWX, relocates it, then `mprotect`s it to RX, ignoring the return
value. That order works under WXN (probe 4). Under W^X, a failed `mprotect` leaves the code
non-executable, so the module crashes when it's called. Without W^X, the code stays writable *and*
executable and runs, and nobody notices.

## Decision

1. **M1 uses the fast interpreter**: the only mode that runs and passes the behaviour tests on
   the target today, with no code generation and no compiler in the trusted base.
2. **No JIT in the guest**, at any milestone, without a new ADR. Fast-JIT doesn't exist for arm64.
   LLVM JIT would put a compiler and writable-executable memory inside the sandbox.
3. **AOT is deferred to M2.** It is reconsidered only if the Pi measurements (#16) show the interpreter's
   cost dominating the M2 workloads, and only with:
   - paging and W^X on in the guest;
   - WAMR's `mprotect` results checked (a patch or an upstream fix);
   - `wamrc` pinned by version and checksum, run on the host, and covered by the threat model as
     trusted code: its output runs natively in the guest.

## Consequences

- **The guest runs no native code that it, or the module, produced.** The attack surface is WAMR's
  interpreter, loader and WASI layer.
- **W^X has to be turned on in any mode** (#24). Without it, one memory-corruption bug in
  WAMR's C code is enough to inject native code into the guest. Turning it on first needs `grow` to
  fail cleanly under `ukvmem` again, and the execute-fault misclassification above to be fixed, or
  assertions to stay on. Until then the product build stays on the spike's configuration and records
  the gap.
  W^X stops code injection, not code reuse (ROP/JOP). Arm's BTI and pointer authentication would be
  the next hardening, but the Pi 4's Cortex-A72 (ARMv8.0) has neither.
- **Costs:** a 1,490,704 B image with the fast interpreter, and +61,440 B (4%) with paging and W^X.
  **Startup is not measured here.** The startup cost asked for in #14 is deferred to the Pi
  measurements (#16), since TCG says nothing about speed. The fast interpreter's load-time rewrite
  counts as startup there. Also not measured: the size of a classic-interpreter or an AOT-runtime image.
- **M2 measurements:** interpreter against JIT (`wasmtime`) will show a large gap on compute-heavy modules.
  That's the price of this decision, and M2 reports the execution mode with every number. Cold
  start and memory are where the comparison should be fair.
- **M3:** the threat model covers the interpreter and the absence of code generation. The security
  tests run with W^X on once it lands. The probes in `wx/` become regression tests in
  `tests/security/` (a `harness` PR).

## Alternatives considered

- **Classic interpreter.** Expected to be smaller and simpler, but not built here, and the two
  interpreters share the same platform risks. Revisit if image size matters more than speed.
- **AOT now.** Faster code, but it needs a host-side LLVM toolchain (WAMR ships `wamrc` binaries for
  x86-64 only) and executable memory in a guest that has no W^X today. Measure first.
- **Fast-JIT or LLVM JIT.** Rejected: not available on arm64, or a compiler inside the sandbox.
