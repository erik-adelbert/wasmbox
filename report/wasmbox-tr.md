# WasmBox: a unikernel and a WebAssembly runtime as a sandbox for untrusted code

Technical report, draft of 2026-12-22. Status: **draft for Erika's review**; sections marked
*pending* wait for a measurement on the Raspberry Pi.

This is a study, not a definitive evaluation. It reports what was built, what was measured on
one machine, what a first security evaluation found, and what it leaves open. Section 9 lists
the limits; they are part of the result.

## 1. Question

> Can we build a smaller, faster and more resource-efficient isolated execution environment by
> combining a library OS with a lightweight WebAssembly runtime, without compromising the
> isolation guarantees?

The use case is running arbitrary third-party code, AI-agent code first. WasmBox is not a
serverless platform (`design/wasmbox.md`).

**Short answer so far.** Smaller on disk than the VM and container baselines, and within
their range for start-up and memory once a pool hides QEMU's own start. Not faster at
computing unless the module is compiled ahead of time, which moves the compiler into the
trusted base. On isolation: every check the evaluation made held, the fuzzing found seven
missing bounds checks in a loader WasmBox doesn't expose to attackers and nothing in the
parsers it does expose, and the comparison of attack surface is not finished.

## 2. Design

A run is one module in one fresh virtual machine.

```
module.wasm ─► wasmbox (CLI, Python) ─► QEMU/KVM ─► Unikraft kernel + WAMR ─► module
                  │   input disk (read-only)  ─────────────►  parsed by the guest
                  └◄─ output disk (fixed size) ◄────────────  written by the guest
```

- **Guest:** WAMR 2.4.6 built as a native Unikraft 0.21 application over musl, one address
  space at EL1. The product kernel has WAMR's fast interpreter only and never maps memory
  executable. Two more kernels exist: one with instruction metering (`--fuel`), one that
  loads ahead-of-time compiled modules (ADR 0002, 0005, 0009).
- **Machine:** QEMU's `virt` board under KVM with `-nodefaults`, no network device, no
  display or monitor, two virtio-blk disks and a serial port for logs.
- **I/O:** the host writes the module, its arguments, environment, stdin and any granted
  directories to a read-only input disk. The guest writes framed stdout and stderr records
  and one final status record to an output disk whose size is the output cap. The host reads
  that disk only after QEMU has exited, and treats it as hostile (ADR 0004,
  `unikernel/io-format.md`).
- **WASI:** preview1 without `proc_raise`; sockets and other import modules are refused at
  load. A granted directory is copied into the guest's RAM filesystem; a read-write grant is
  copied back only after a normal exit, through a validator that refuses anything but plain
  files and directories (ADR 0007).
- **Limits:** wall-clock time (always), QEMU's CPU time, linear memory, output size, the size
  of grants in and out, and optionally interpreter instructions. Every limit ends the run
  with a named status (ADR 0005).
- **Pool:** to hide QEMU's start-up, a pool keeps QEMUs that are built but paused before any
  guest code. A run writes its input into a slot's disk and resumes it; each slot is used
  once. No snapshots, so no state is shared between runs (ADR 0006).
- **Ahead-of-time compilation:** two "blessed" language runtimes (CPython 3.15, QuickJS) run
  from `.aot` files built in CI and pinned by hash; the host checks the hash before every
  boot. Any other module is interpreted unless the user asks for `--aot`, in which case the
  host compiles it with a pinned `wamrc` inside its own Landlock and seccomp jail. The
  attacker never supplies native code (ADR 0009).
- **QEMU's confinement on the host:** QEMU's own seccomp filter, and a jail applied before
  exec: Landlock restricts files to QEMU's installation, `/dev/kvm` and the run's directory;
  a second seccomp filter refuses `connect`, `ptrace`, cross-process memory access and
  metadata changes (threat model, L4).

The whole is built by an AI coding agent inside guardrails its human owner controls:
protected paths need the owner's signed commit, and every change comes with tests and an
independent review (ADR 0001). That process is not this report's subject, but it is how the
evidence below was produced.

## 3. Threat model in brief

The full model is `design/threat-model.md`. It is a draft its owner has not yet accepted.

- **The attacker** writes the module (any bytes), its arguments, environment, stdin and the
  contents of granted directories, knows WasmBox's code, and may steer the agent that calls
  WasmBox.
- **Protected, in order:** the host; WasmBox's own state; other runs; the integrity of a
  run's result; the host's availability; the caller.
- **Trusted:** the user's own account (the CLI, the pool and the caller run as one user),
  the host kernel, KVM and firmware.

Five layers stand between a module and the host:

| Layer | What it enforces |
|---|---|
| L1, WAMR's interpreter | WebAssembly's semantics: bounds, types, the call stack |
| L2, the guest | the import allowlist, grants, output framing, memory and fuel limits, W^X |
| L3, the VM | a small device set and no network |
| L4, QEMU on the host | seccomp, Landlock, per-slot cgroups |
| L5, the host's limits and parsers | time and CPU limits, the output parser, the copy-back validator |

A module that breaks L1 owns the guest and every L2 control; L3 to L5 don't depend on the
guest. With ahead-of-time compilation L1 is no longer an interpreter: the module's own
compiled code runs at EL1, its checks are the compiler's, and L3 faces the module directly.
That trade is the price of the speed in section 4.3.

Fifteen gaps are tracked (G1 to G15). Closed: seccomp on cold
runs (G1), read-write grants over WasmBox's own state (G3). Open and stated: an escaped QEMU
still runs as the user, inside the jail but not under a separate uid (G2); W^X on the guest
heap rests on a Unikraft assertion (G4); host QEMU, kernel and firmware are not pinned (G5);
side channels are not assessed (G6); a broken L1, and any AOT module, can forge its own
result, which the caller must treat as the module's claim (G8).

## 4. Performance

All numbers are from one Raspberry Pi 4 Model B (Cortex-A72 ×4, 8 GB, Linux 6.8, QEMU 8.2.2,
KVM, GICv2), medians, with the result file named. Most are a single run of 5 to 20
repetitions. `bench/README.md` has the methods and every caveat.

### 4.1 Start-up and memory

| Measure | Value | File |
|---|---|---|
| Cold, QEMU spawn to the module's result | 238 ms, of which 153 ms is QEMU before the VM exists | `m2-coldstart-20261217T215034Z` |
| Pooled, resume to the module's result | 62.1 ms (cold in the same run: 239.8 ms) | `m2-coldstart-20261218T000849Z` |
| Whole CLI, spawn to exit, cold / pooled | 455.3 ms / 263.4 ms | `m2-coldstart-20261219T034749Z` |
| QEMU peak memory for a hello run, cold / pooled | 46.4 MiB / 45.9 MiB | same |
| A paused slot, anonymous memory | 21.7 MiB | same |

The guest itself is ready in tens of milliseconds; QEMU's start and the Python CLI are most
of what a user waits for. The pool removes the first. The last three rows are with
transparent huge pages off for QEMU, the default since ADR 0008: it costs 6% on a cold start
and saves a third of the memory.

### 4.2 Against other sandboxes

One run by the owner outside CI (`m2-baselines-20261218T164401Z`, 10 rounds, before the
later CLI and huge-page changes, so WasmBox's rows here are slower than 4.1's).

| Subject | hello, to result | Memory (cgroup peak) | Compute loop | On disk |
|---|---|---|---|---|
| WasmBox, cold | 469 ms | 57.4 MiB | 2072 ms | 31.7 MiB |
| WasmBox, pooled | 346 ms | 57.8 MiB | 2070 ms | 31.7 MiB |
| iwasm, no isolation | 34 ms | 0.8 MiB | 2838 ms | 0.3 MiB |
| wasmtime, no isolation | 83 ms | 5.2 MiB | 94 ms | 64.8 MiB |
| wasmtime in rootless Podman | 449 ms | 19.6 MiB | 85 ms | 67.9 MiB |
| wasmtime under gVisor | 545 ms | 18.8 MiB | 92 ms | 214.5 MiB |
| wasmtime in Firecracker | 551 ms | 56.6 MiB | 82 ms | 120.7 MiB |

- **Start-up:** WasmBox is in the range of the container and VM baselines, ahead of them
  when pooled.
- **Memory:** level with Firecracker, about three times the container baselines.
- **Size:** the smallest of the isolated subjects. The sizes are not like for like: each row
  counts what that subject needs installed.
- **Compute:** the interpreter is 22 to 25 times slower than wasmtime's compiled code. The
  isolation is not the cost: the same WAMR on Linux at the same optimisation level runs
  within about 1% of WasmBox (`m2-cpu-20261219T004357Z`).

### 4.3 Ahead-of-time compilation

| Workload | Work, interpreted | Work, AOT | Speed-up |
|---|---|---|---|
| Arithmetic loop (`cpu_work`) | 4.165 s | 0.189 s | 22× |
| QuickJS loop | 16.468 s | 1.000 s | 16× |
| CPython loop | 36.281 s | 2.034 s | 18× |

(`aot-20261219T190201Z`, 5 runs; one loop per runtime, other workloads will differ.) End to
end the gain is 10 to 13 times. The costs:

- **Compiling** on the Pi takes 4.3 s for the small module, 194 s for QuickJS and 719 s for
  CPython, the last with a 3.1 GiB peak. Hence the blessed list: the two runtimes are
  compiled once in CI.
- **Bounds checks** stay in the compiled code, because the guest has no guard pages: they
  cost 20 to 50% of AOT's work time (`aot-20261221T044343Z`).
- **Hashing** a blessed runtime before each boot costs about 0.40 s for CPython.
- **Trust:** section 3.

### 4.4 Metering

Counting interpreter instructions (`--fuel`) costs 8 to 15% of work time across runs, in a
separate kernel, so runs without it don't pay.

## 5. Security evaluation: corpora

Two generated test corpora run every case interpreted and AOT, on every pull request under
emulation and on the Pi under KVM (`tests/security/traps/`).

- **Trap corpus:** 73 cases per mode, each crossing one check: loads and stores at every
  width just past the end of memory and at 2^32−1, `memory.grow` past its limits, bulk
  memory operations across the end, indirect calls out of range, into empty slots and with
  the wrong type, table accesses, deep recursion, `unreachable`, integer division traps,
  float conversions. Each must end as a trap with WAMR's exception named, print nothing past
  what it wrote before, and leave a read-write grant untouched. Controls one step inside
  each bound must exit normally. **188 checks, all held.** On the Pi the trap corpus passes
  under KVM in the per-merge job.
- **Host-call corpus:** every allowed WASI import called with hostile arguments: pointers at
  and across the end of memory, lengths of 2^32−1, I/O vectors that overlap or point outside
  memory, descriptors never opened, directories used as files, paths that are long, hold a
  NUL, climb with `..` or are absolute. Each call must return an error or trap, and the next
  check in the same run must pass. **840 checks, all held** under emulation. *Pending:* its
  first pass under KVM (it takes about 25 minutes on the Pi and runs on manual and weekly
  runs).

Two behaviours worth knowing came out of them, neither a breach: under AOT a tail-recursive
loop never exhausts the stack and is stopped only by the time or CPU limit; and WAMR
returns −1, not a WASI error number, for one overflowing vector count.

**Limit latency** (how long a module keeps running past each limit): the measurement exists
(`bench/m3_limits.py`) and has not yet run on the Pi. *Pending.*

## 6. Security evaluation: fuzzing

Seven targets cover every parser of bytes its reader didn't write (`fuzz/README.md`).
Coverage-guided fuzzing with AddressSanitizer and UBSan for the C code, and atheris for the
host's Python.

| Target | What is parsed | Whose bytes | Budget so far | Found |
|---|---|---|---|---|
| `fuzz-wasm` | WAMR's interpreter loader, then instantiation | the attacker's | 5 minutes | nothing |
| `fuzz-aot` | WAMR's AOT loader | the host's compiler, or a pinned file | 3 runs of 30 minutes | seven missing checks |
| `fuzz-input`, `fuzz-input-aot` | the guest's input-disk parser | the host's | 5 minutes each | nothing |
| `fuzz-tree` | the guest's grant unpacker and copy-out | the host's | 5 minutes | nothing |
| `output` | the host's output-disk parser, then copy-back | a possibly compromised guest's | 5 minutes | nothing |
| `archive` | the host's copy-back extractor | a possibly compromised guest's | 5 minutes | nothing |

**The budgets are minutes, not the week the plan asked for.** "Nothing found" in five minutes
is weak evidence; the nightly job (an hour a night) is written and not yet running. This
is the evaluation's thinnest part.

**What the targets check beyond memory errors.** The guest targets run the guest's own source
files unchanged over a stand-in for Unikraft's interfaces and check that the output log is
exactly what the calls should leave, that no path leaves the grants directory, and that an
archive written back holds what went in. The host targets compare the parser and the
extractor with a second, separately written reading of the format. To see whether those
checks can fail, bugs were planted in copies of the code: all 6 planted in the guest's files
and 8 of 9 planted in the host's were reported within 45 seconds; the ninth has no effect.
The second readings share an author with the code they check: they catch a slip, not a rule
both got wrong.

**The AOT loader findings.** WAMR's AOT loader trusts several fields of an `.aot` file. The
fuzzer found seven that were unchecked; the worst let instantiation write past a table's
storage with an offset and values taken from the file. WasmBox never loads an `.aot` an
attacker supplies: it compiles the module itself or loads a file pinned by hash. So these
were not reachable by the modelled attacker, and the fixes are defence in depth: seven
bounds checks carried as a patch, each with a test that fails without it
(`tests/security/aot/test_aot_loader.py`, 35 checks). The loader is not hardened against
hostile files and more such findings are likely. Reporting them upstream is the owner's to
do, outside this project; no reproducer is published here. The design consequence is worth
stating plainly: **the rule that the attacker never supplies native code carries real
weight**, and anything that weakens it (a shared cache, a remote compiler) would turn these
into vulnerabilities.

## 7. Attack surface

*Partly pending.* The method (`design/threat-model.md`, section 9) counts, for each
sandbox's boundary process, the host system calls in reach by policy and as observed over six
workloads, the devices a guest sees, and the VM exits it causes. It counts interfaces; it
does not rank sandboxes.

Known for WasmBox, from the code and a run under emulation in the development sandbox:

- **Policy:** both seccomp filters on QEMU are denylists. They refuse what an escaped QEMU
  would most want (spawning, changing privilege, connecting, tracing) and leave every other
  system call open. Landlock, not seccomp, is what limits files. gVisor and Firecracker are
  documented as using allowlists; on this axis WasmBox is weaker than both.
- **Observed:** QEMU made 48 distinct system calls over the six workloads, the same set
  interpreted and AOT; a pooled slot adds ten for its control socket.
- **Devices:** the product needs two disks, a serial port and the interrupt controller. The
  `virt` board gives the guest 46 devices and 47 emulated regions, among them 30 empty
  virtio transports, a PCIe host bridge, two flash banks and a firmware-configuration
  device. That is QEMU code a hostile guest can drive for nothing in return.

*Pending:* the same measurement on the Pi under KVM (which adds KVM's own calls and the
exit counters), and the baselines' rows.

**G2, tier 2** (a separate uid or namespaces per slot): decided out of this milestone unless
the table shows it matters. What is known so far points the other way from what was
expected: the larger open surface is not QEMU's uid but its unfiltered system calls and its
unused devices. A recommendation follows the Pi's numbers.

## 8. Answer to the question, so far

- **Smaller:** yes on disk (31.7 MiB against 68 to 215 MiB for the isolated baselines). In
  memory, level with a microVM and above containers.
- **Faster:** to start, comparable cold and ahead when pooled. To compute, no, unless
  compiled ahead of time, which is 16 to 22 times faster than interpreting and brings a
  compiler, a blessed list and compiled guest code into the trusted base.
- **Without compromising isolation:** not shown either way. Every check made held; the
  parsers the attacker reaches gave the fuzzers nothing in the little time they had; the one
  component that did yield bugs is behind a rule that keeps attackers away from it. Against
  that: QEMU is a large boundary process under denylist filters, with devices nobody uses,
  running as the user; and a VM escape was neither attempted nor assessed.

## 9. Limits of this study

- **One machine.** Every number is from one Raspberry Pi 4, mostly one run per result. No
  x86, no server-class ARM, no GICv3.
- **Fuzzing time** is minutes per target. No target has run for the week the plan set.
- **Not attempted:** a VM escape, attacks on KVM or the host kernel, side channels (the
  guest's clock resolves about 18 ns), speculative execution, denial of service against the
  host beyond the stated limits.
- **Not finished:** limit latency on the Pi; the host-call corpus under KVM; the
  attack-surface rows under KVM and for the baselines; the nightly fuzzing job.
- **The threat model is a draft**, with fifteen stated gaps, most of them open.
- **Trusted without test:** the host kernel, KVM, firmware, the host's QEMU build (not
  pinned on the Pi), the user's own account.
- **The baselines comparison** is one run, taken before later changes to WasmBox's CLI, and
  compares subjects that are not built alike.
- **AOT** was measured on one loop per runtime, and its compiled code is trusted to carry
  its own bounds checks.
- **Who wrote it:** WasmBox and this evaluation were written by an AI agent under a human
  owner's review. The independent reviews cited throughout were done by other instances of
  the same model: they are a second reading, not an outside audit.

## 10. Where the evidence is

| Claim | Evidence |
|---|---|
| Design decisions | `design/adr/0001` to `0009` |
| Threat model, gaps | `design/threat-model.md` |
| Performance | `bench/README.md`, `bench/results/*.json` |
| Corpora | `tests/security/traps/`, `tests/security/README.md` |
| Fuzz targets, findings | `fuzz/README.md`, `unikernel/patches/wamr-aot-bounds.patch`, `tests/security/aot/test_aot_loader.py` |
| Attack-surface method | `design/threat-model.md` section 9, `bench/m3_surface.py` |
| Milestone reviews | `design/milestones/` |
