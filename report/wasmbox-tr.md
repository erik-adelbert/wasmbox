# WasmBox: a unikernel and a WebAssembly runtime as a sandbox for untrusted code

Technical report of 2026-12-26. Status: **reviewed by its owner** (Erika, 2026-12-26); section 9 lists what is not finished.

This is a study, not a definitive evaluation. It reports what was built, what was measured on
one machine, what a first security evaluation found, and what it leaves open. Section 9 lists
the limits; they are part of the result.

## 1. Question

> Can we build a smaller, faster and more resource-efficient isolated execution environment by
> combining a library OS with a lightweight WebAssembly runtime, without compromising the
> isolation guarantees?

The use case is running arbitrary third-party code, AI-agent code first. WasmBox is not a
serverless platform (`design/wasmbox.md`).

**Short answer so far.** Smaller on disk than the VM and container baselines, by a count
of files that is not like for like. To start, inside their range cold under QEMU and ahead
of them from a pool, or cold under Firecracker, which the product now prefers (7.2); in
memory, level with the microVM and about three times the containers under QEMU; under
Firecracker the monitor's own peak is a quarter of QEMU's (7.2), a figure not measured
the way the baselines' were. Much slower
at computing while it interprets; compiled ahead of time it reaches about the speed of a
compiling runtime on the one loop compared, and that moves a compiler into the trusted base.
On isolation: every check in the two corpora held, a few minutes of fuzzing found unchecked
fields in a loader WasmBox doesn't expose to attackers and no crash in the parsers it does
expose, and the comparison of attack surface is not finished.

## 2. Design

A run is one module in one fresh virtual machine.

```
module.wasm ─► wasmbox (CLI, Python) ─► monitor/KVM ─► Unikraft kernel + WAMR ─► module
                  │   input disk (read-only)  ─────────────►  parsed by the guest
                  └◄─ output disk (fixed size) ◄────────────  written by the guest
```

- **Guest:** WAMR 2.4.6 built as a native Unikraft 0.21 application over musl, one address
  space at EL1. The product kernel has WAMR's fast interpreter only and its mapping layer never grants
  execute. Two more kernels exist: one with instruction metering (`--fuel`), one that
  loads ahead-of-time compiled modules (ADR 0002, 0005, 0009).
- **Monitor:** Firecracker v1.19.0 where it can run (arm64 Linux with KVM), QEMU elsewhere
  or when asked for (`--monitor qemu`); the result of a run names the one used and why
  (ADR 0013, 0015). **Sections 2 to 7.1 describe and measure WasmBox under QEMU**, the only
  monitor until 25 December: where they say QEMU they mean it. 7.2 reports Firecracker
  and what differs under it.
- **Machine under QEMU:** the `virt` board under KVM with `-nodefaults`, no network device, no
  display, two virtio-blk disks and a serial port for logs. A cold run has no control
  socket; a pooled slot has one that only the pool reaches.
- **I/O:** the host writes the module, its arguments, environment, stdin and any granted
  directories to a read-only input disk. The guest writes framed stdout and stderr records
  and one final status record to an output disk whose size sets the output cap. The host
  reads that disk only after QEMU has exited (the Docker fallback excepted, G10), and treats
  it as hostile (ADR 0004,
  `unikernel/io-format.md`).
- **WASI:** preview1 without `proc_raise`; WAMR's socket extension and other import
  modules are refused at load, and preview1's four socket calls fail on every descriptor. A granted directory is copied into the guest's RAM filesystem; a read-write grant is
  copied back only after a normal exit, through a validator that refuses anything but plain
  files and directories (ADR 0007).
- **Limits:** wall-clock time (always), QEMU's CPU time, linear memory, output size, the size
  of grants in and out, and optionally interpreter instructions. The time, CPU, instruction and
  output limits end the run with a named status; the memory limit makes `memory.grow` fail;
  a grant over its size is refused or not copied back (ADR 0005, 0007).
- **Pool:** to hide QEMU's start-up, a pool keeps QEMUs that are built but paused before any
  guest code. A run writes its input into a slot's disk and resumes it; each slot is used
  once. No snapshots, so no state is shared between runs (ADR 0006). Firecracker has no
  pool: its cold run is faster than a pooled QEMU's on the one module compared (7.2,
  ADR 0015), so by default a run that names a pool goes cold under Firecracker and says
  so; the pool is used with `--monitor qemu` and on hosts without Firecracker.
- **Ahead-of-time compilation:** two "blessed" language runtimes (CPython 3.15, QuickJS) run
  from `.aot` files built in CI and pinned by hash; the host checks the hash before every
  boot. Any other module is interpreted unless the user asks for `--aot`, in which case the
  host compiles it with a pinned `wamrc` inside its own Landlock and seccomp jail. The
  attacker never supplies native code (ADR 0009).
- **QEMU's confinement on a Linux host:** QEMU's own seccomp filter, and a jail applied before
  exec: Landlock lets QEMU read the system directories (`/usr`, `/lib`, `/bin`, `/sbin`,
  `/etc`, `/sys`) and write only `/dev/kvm`, `/dev/null` and the run's directory;
  a second seccomp filter refuses `connect`, `ptrace`, cross-process memory access and
  metadata changes (threat model, L4).

The whole is built by an AI coding agent inside guardrails its human owner controls:
protected paths need the owner's signed commit (ADR 0001), and by project rule code changes
come with tests and a review by a fresh instance of the same model. That process is not this report's subject, but it is how the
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
| L4, the monitor on the host | under QEMU: seccomp (an allowlist once the guest runs, under KVM), Landlock, per-slot cgroups; under Firecracker: seccomp allowlists, Landlock, no cgroup (7.2) |
| L5, the host's limits and parsers | time and CPU limits, the output parser, the copy-back validator |

A module that breaks L1 owns the guest and every L2 control; L3 to L5 don't depend on the
guest. With ahead-of-time compilation L1 is no longer an interpreter: the module's own
compiled code runs at EL1, its checks are the compiler's, and L3 faces the module directly.
That trade is the price of the speed in section 4.3.

Fifteen gaps are tracked (G1 to G15). Closed: seccomp on cold
runs (G1), read-write grants over WasmBox's own state (G3, for the state
WasmBox has today, with residual cases listed). Open and stated: an escaped monitor, QEMU or Firecracker,
still runs as the user, inside the jail but not under a separate uid (G2); W^X on the guest
heap rests on a Unikraft assertion (G4); host QEMU, kernel and firmware are not pinned (G5; Firecracker's binary is, by checksum);
side channels are not assessed (G6); a broken L1, and any AOT module, can forge its own
result, which the caller must treat as the module's claim (G8).

## 4. Performance

All numbers in this section are from one Raspberry Pi 4 Model B (Cortex-A72 ×4, 8 GB, Linux 6.8, QEMU 8.2.2,
KVM, GICv2), medians, with the result file named. Most are a single run of 5 to 20
repetitions. `bench/README.md` has the methods and every caveat.

### 4.1 Start-up and memory

| Measure | Value | File |
|---|---|---|
| Cold (variant `quiet`), QEMU spawn to the module's result | 238 ms, of which 153 ms is QEMU before the VM exists | `m2-coldstart-20261217T215034Z` |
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
later CLI and huge-page changes, so WasmBox's rows here are slower than 4.1's; memory here is a cgroup
peak, in 4.1 QEMU's peak RSS).

| Subject | hello, to result | Memory (cgroup peak) | Compute loop | On disk |
|---|---|---|---|---|
| WasmBox, cold | 469 ms | 57.4 MiB | 2072 ms | 31.7 MiB |
| WasmBox, pooled | 346 ms | 57.8 MiB | 2070 ms | 31.7 MiB |
| iwasm (`-Os` build), no isolation | 34 ms | 0.8 MiB | 2838 ms | 0.3 MiB |
| wasmtime, no isolation | 83 ms | 5.2 MiB | 94 ms | 64.8 MiB |
| wasmtime in rootless Podman | 449 ms | 19.6 MiB | 85 ms | 67.9 MiB |
| wasmtime under gVisor | 545 ms | 18.8 MiB | 92 ms | 214.5 MiB |
| wasmtime in Firecracker | 551 ms | 56.6 MiB | 82 ms | 120.7 MiB |

- **Start-up:** WasmBox is in the range of the container and VM baselines, ahead of them
  when pooled.
- **Memory:** level with Firecracker, about three times the container baselines.
- **Size:** the smallest of the isolated subjects by this count, which is not like for like:
  each row counts a different, partial set of files (the JSON's `method.size`). WasmBox's
  leaves out Python and QEMU's libraries; Podman's leaves out Podman itself.
- **Compute:** the interpreter is 22 to 25 times slower than wasmtime's compiled code. The
  isolation is a small part of that: against the same WAMR built for Linux, the VM and its
  toolchain cost this loop about 2 to 3% (`m2-cpu-20261219T004357Z`).

### 4.3 Ahead-of-time compilation

| Workload | Work, interpreted | Work, AOT | Speed-up |
|---|---|---|---|
| Arithmetic loop (`cpu_work`) | 4.165 s | 0.189 s | 22× |
| QuickJS loop | 16.468 s | 1.000 s | 16× |
| CPython loop | 36.281 s | 2.034 s | 18× |

(`aot-20261219T190201Z`, 5 runs; one loop per runtime, other workloads will differ.) End to
end the gain is 10 to 13 times. That brings WasmBox to about wasmtime's speed on the
arithmetic loop, not ahead of it, and only in a comparison across runs. The costs:

- **Compiling** on the Pi takes 4.3 s for the small module, 194 s for QuickJS and 719 s for
  CPython, the last with a 3.1 GiB peak. Hence the blessed list: the two runtimes are
  compiled once in CI.
- **Bounds checks** stay in the compiled code, because the guest has no guard pages: they
  add 20 to 50% to the work time of the same code compiled without them (`aot-20261221T044343Z`).
- **Hashing** a blessed runtime before each boot costs about 0.40 s for CPython.
- **Trust:** section 3.

### 4.4 Metering

Counting interpreter instructions (`--fuel`) costs 8 to 15% of work time across runs, in a
separate kernel, so runs without it don't pay.

## 5. Security evaluation: corpora

Two generated test corpora run every case interpreted and AOT, on every pull request under
emulation (`tests/security/traps/`). On the Pi under KVM the trap corpus runs on each push to
main, the host-call corpus on manual and weekly runs.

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
  check in the same run must pass. **840 checks (754 hostile calls, 86 controls), all held** under
  emulation and, on the manual run of 2026-12-22, on the Pi under KVM.

Two behaviours worth knowing came out of them, neither a breach: under AOT a tail-recursive
loop never exhausts the stack and is stopped only by the time or CPU limit; and WAMR
returns −1, not a WASI error number, for one overflowing vector count.

One test outside the corpora did fail once: an adversarial script case of the blessed-runtime
suites, which made CPython follow a stray pointer and asserted a trap, ended as a normal exit
in one of three local runs under emulation (#199). The read stayed inside the module's own
memory, where a stray pointer can happen to be usable: with CPython's hash seed fixed the case
exited cleanly 40 times in 40. That is a wrong assumption in the test, not an escape. The
case now reads 2 GiB away, outside linear memory, and trapped 160 times in 160 under
emulation and in its first run under KVM on the Pi.

**Limit latency** (how far a module gets past each limit; Pi, KVM, 20 cold runs each,
`bench/results/m3-limits-20261222T224144Z-5f6617818e57.json`):

| Limit | Interpreted | AOT |
|---|---|---|
| `--timeout 2`: seconds past the limit, median (range) | 0.014 (0.009–0.016) | 0.012 (0.009–0.017) |
| `--cpu-ms 1500`: QEMU CPU ms past the limit, median (range) | 41 (22–48) | 40.5 (22–47) |
| `--max-output 64K`: most stdout bytes received | 65,408 | 65,408 |
| `--memory 4M`: pages reached before `memory.grow` fails | 64 of 64 | 64 of 64 |

The two limits the host polls let a module run on for tens of milliseconds: at most 17 ms
past the time limit and 48 ms of CPU past the CPU limit, in this one run. The output and
memory limits are exact. AOT changes none of them. A security test now holds each polled limit to 100 ms under KVM.

## 6. Security evaluation: fuzzing

Seven targets cover WAMR's two loaders, the guest's input and grant parsers, and the host's
output parser and extractor (`fuzz/README.md`). Not fuzzed: `wamrc`, which parses the
attacker's wasm on the host inside its jail; WAMR's WASI layer; the interpreter itself; the
kernel command line's parser.
Coverage-guided fuzzing with AddressSanitizer and UBSan for the C code, and atheris for the
host's Python.

| Target | What is parsed | Whose bytes | Budget so far | Found |
|---|---|---|---|---|
| `fuzz-wasm` | WAMR's interpreter loader, then instantiation | the attacker's | 5 minutes | nothing |
| `fuzz-aot` | WAMR's AOT loader | the host's compiler, or a pinned file | runs of up to 30 minutes | seven unchecked fields; nothing in 30 minutes after the fixes |
| `fuzz-input`, `fuzz-input-aot` | the guest's input-disk parser | the host's | 5 minutes each | nothing |
| `fuzz-tree` | the guest's grant unpacker and copy-out | the host's | 5 minutes | nothing |
| `output` | the host's output-disk parser, then copy-back | a possibly compromised guest's | 5 minutes | nothing |
| `archive` | the host's copy-back extractor | a possibly compromised guest's | 5 minutes | nothing |

**The budgets are minutes.** The plan asked for a week of nightly runs, 5 to 20 minutes a
target each night. "Nothing" means no crash and no failed check; UBSan recorded
undefined-behaviour sites in both WAMR loaders, and those are not triaged. "Nothing found" in
five minutes is weak evidence. This is the evaluation's thinnest part.

**The nightly job has run once.** It gives every target 57 minutes in all each night on a
hosted arm64 runner (the WAMR interpreter loader 20, the AOT loader 10, the output parser 7,
the others 5 each) and keeps the corpora from one night to the next. Its first scheduled run,
on 2026-12-23, found nothing in any target: no crash, no failed check. UBSan recorded 3
undefined-behaviour sites in the interpreter loader and 10 in the AOT loader, untriaged as
before. One night is not the week the plan asked for.

**What the targets check beyond memory errors.** The guest targets run the guest's own source
files unchanged over a stand-in for Unikraft's interfaces and check that the output log is
exactly what the calls should leave, that no path leaves the grants directory, and that an
archive written back holds what went in. The host targets compare the parser and the
extractor with a second, separately written reading of the format. To see whether those
checks can fail, bugs were planted in copies of the code: all 6 planted in the guest's files
and 8 of 9 planted in the host's were reported within 45 seconds; the ninth has no effect.
The second readings share an author with the code they check: they catch a slip, not a rule
both got wrong.

**The AOT loader findings.** The AOT loader of WAMR 2.4.6 trusts several fields of an `.aot` file. The
fuzzer found seven that were unchecked; one let instantiation write past a table's
storage with an offset and values taken from the file. One of the seven is already fixed
upstream. WasmBox never loads an `.aot` an
attacker supplies: it compiles the module itself or loads a file pinned by hash. So these
were not reachable by the modelled attacker, and the fixes are defence in depth: checks on seven
fields carried as a patch, each with a test that fails without it
(`tests/security/aot/test_aot_loader.py`, 35 checks). The loader is not hardened against
hostile files and more such findings are likely. Reporting them upstream is the owner's to
do, outside this project; no reproducer is published here. The design consequence is worth
stating plainly: **the rule that the attacker never supplies native code carries real
weight**, and anything that weakens it (a shared cache, a remote compiler) would put this
loader in an attacker's reach.

## 7. Attack surface

*The baselines are compared by policy only; nothing of theirs is measured.* The method (`design/threat-model.md`, section 9) counts, for each
sandbox's boundary process, the host system calls in reach by policy and as observed over six
workloads, the devices a guest sees, and the VM exits it causes. It counts interfaces; it
does not rank sandboxes.

WasmBox's rows, from the code and one run on the Pi under KVM
(`bench/results/m3-surface-20261222T201138Z-c74f70a12a62.json`):

- **Policy:** both seccomp filters on QEMU are denylists. They refuse what an escaped QEMU
  would most want (spawning, changing privilege, connecting, tracing) and leave every other
  system call open. Landlock, not seccomp, is what limits files. This is the weak
  point of WasmBox's row. Read from their sources at the pinned versions, Firecracker and
  gVisor's Sentry both run under allowlists (59 calls; 59 to 82 by configuration), restrict
  `ioctl` to named requests and forbid new executable mappings. QEMU under WasmBox has none
  of the three.
- **System calls observed:** QEMU made 48 distinct system calls over the six workloads, the
  same set interpreted and AOT; a pooled slot adds ten for its control socket and the slot's
  exit. Most are set-up: **while the guest runs, QEMU makes 24** (27 in a pooled slot). An
  allowlist for the guest's lifetime would be about that long; none has been written.
- **VM exits observed:** a run that ends by itself causes 720 to 950 exits, of which 410 to
  610 are MMIO exits that reach QEMU's device emulation; the rest stay in the kernel (the
  interrupt controller), plus one hypercall to power off.
- **Devices:** the product needs two disks, a serial port, the interrupt controller, the
  timer and PSCI (what else Unikraft's platform code probes isn't measured). The
  `virt` board gives the guest 46 devices and 47 emulated regions, among them 30 empty
  virtio transports, a PCIe host bridge, two flash banks and a firmware-configuration
  device. That is QEMU code a hostile guest can drive for nothing in return.

*Not done:* anything measured for the baselines (their observed calls, devices and exits),
and Podman's default profile, which wasn't read. A filter's length is not its strength, and
this comparison is of policies as written.

### G2 tier 2: does the table say it matters?

Tier 2 is a uid per slot, or user and network namespaces: what Firecracker's jailer gives.
It was left out of this milestone unless the table showed it mattered (#188).

**What it would close.** Today an escaped QEMU runs as the user inside the tier 1 jail. It
can still signal the user's processes, send a datagram to a Unix socket it can name, `stat`
any path, read `/etc` and `/sys`, and leave its cgroup. A uid of its own closes the first
two and makes the rest less useful. These are real, and each is a nuisance or a leak, not a
way out.

**What it would not close.** The way out of a jail of this kind is the host kernel. An
escaped QEMU can make every system call the two denylists don't name, with any `ioctl`
request, and may map memory executable. A uid per slot and namespaces change nothing there:
a kernel bug reached from an unprivileged uid is as reachable from another one. The table
puts the widest gap in this place, not in the uid, and the two baselines read from source
close it first (an allowlist, `ioctl` by request, no executable mappings) and add the uid
second.

**Assessment.** The table doesn't show that tier 2 matters more than was thought. It shows
that something else matters more. In order of what each buys for its cost:

1. **An allowlist for QEMU from the first `KVM_RUN`**, with `ioctl` limited to the requests
   seen. 24 calls were seen with the guest running, 27 in a pooled slot. It needs no root.
   Its risk is killing honest runs on a path the six workloads didn't take, so it wants its
   own corpus of rare paths (errors, a full disk, a limit kill, the pool's handoff) first.
2. **A smaller machine.** 46 devices where the product uses a handful; 410 to 610 exits a
   run reach QEMU's emulation. Fewer devices is less QEMU code in a hostile guest's reach,
   which is where an escape would start. Not tried; Unikraft's probing of the board isn't
   mapped.
3. **Tier 2 itself.** Worth having after the two above, and it needs root to set up, which
   changes how WasmBox is installed.

**Decision** (the owner, 2026-12-23): tier 2 stays out of this milestone; the next one opens
with items 1 and 2 (#212, #213), and tier 2 follows them (#214). When this section was
written none of the three was built. Items 1 and 2 have been taken up since; 7.1 reports
them. Tier 2 is not built for QEMU, and will not be (ADR 0012): under the list three of
the five things it was to close are closed (signals to the user's processes, datagrams,
leaving the cgroup); `stat` of any path and reading `/etc`, `/sys` and `/usr` are not. A
uid of its own would close `stat` of the user's files where the home directory is closed
to others, and nothing else of the two. The question goes to Firecracker's jailer (M3.6).

### 7.1 After the table: an allowlist, and what a smaller machine would take

*Added 2026-12-24. The bullets above describe WasmBox as it was measured on 22 December;
this section describes what changed.*

**The allowlist (ADR 0010).** QEMU has no hook at its first `KVM_RUN`, and a seccomp filter
can only be installed by the process itself. A small preloaded library (`wbshim.so`, about
a hundred lines of C) wraps `ioctl` and installs the filter, over every thread, at the
first `KVM_RUN`: before that call no guest instruction has run and QEMU has read nothing
an attacker chose. It is on by default under KVM. Emulation, which the tests use, has no
such trigger and keeps the two denylists.

- **What it holds:** 49 system calls named, 47 allowed and two answered with an error
  number. `ioctl` passes 16 requests (11 seen on the Pi, five added by reasoning for other
  hosts). `mmap` and `mprotect` pass no executable and no file mapping. `clone` passes
  only thread flags, `tgkill` only QEMU itself. No `execve`, no `socket`.
- **How it was drawn:** from three traced runs on the Pi, the last two over a corpus of
  rare paths (QEMU's errors, a full output disk, each limit's kill, the pool's handoff).
  Each run showed a call the others had not, so the list is their union plus what the
  same code paths imply. A later traced run under the list saw 32 of the 49 names and no
  call outside it.
- **Anything else kills QEMU**, and the run ends as a host error that says so. The suites
  pass on the Pi with the list on, the host-call corpus included (840 of 840).
- **One request left out on purpose, and tested.** QEMU re-registers guest memory
  (`KVM_SET_USER_MEMORY_REGION`) only if the guest writes to the board's flash, which the
  product never does. A probe kernel that does it reaches the flash without the list;
  under KVM with the list QEMU dies at the write, the run is a host error, and the next
  run is normal (`tests/security/qemu/test_filter.py`, 133 of 133 on the Pi). The test
  shows that QEMU dies there, not which call killed it.
- **Cost**, with and without the list on one commit, medians of 15
  (`m2-coldstart-20261224T021515Z`): a cold `wasmbox run` goes from 447.3 to 461.7 ms
  (3%, quartiles apart) and a pooled one from 277.0 to 284.2 ms (2.6%, quartiles
  overlapping). No memory cost.

So the policy bullet above is out of date in one respect: once the guest runs, under KVM,
QEMU is under an allowlist with `ioctl` by request and no executable mapping, as the two
baselines are. Before the first guest instruction it is still under two denylists. The
list was drawn from one host and one QEMU version; a QEMU update that adds a call on a
common path would kill every run until the list follows.

**Core dumps.** Reviewing the flash test showed that a QEMU killed by the list, or by a
crash, could leave a core file with the guest's memory in it. QEMU now starts with a core
limit of zero on every path and marks guest memory as not dumpable. On a host that pipes
cores to a handler, QEMU's own memory would still reach it; the Pi's setting was not
checked.

**A smaller machine (ADR 0011).** One region was removed (`highmem=off`: 46 emulated
regions, from 47), at no measured cost. The rest of the `virt` board cannot be switched
off from QEMU's command line, and a QEMU of our own was rejected. The residue is named in
the threat model.

The other way to a smaller machine is another monitor. A spike ran the product's code
under Firecracker v1.19.0 on the Pi: the same unikernel and runtime, built for
Firecracker's memory layout, booted and finished a hello run five times of five
(`fc-spike-20261224T032225Z`). It needed one fix to Unikraft's memory-region code, a bug
that only this layout reaches. The spike's times (about 70 ms from start to exit, where
QEMU takes about 250 ms for the same) and memory (29 MiB peak for the monitor, against
about 69 MiB) are five runs on a 1 ms clock: sizes, not results. Nothing else was tried
under Firecracker: no limits, no pool, no containment test, no suite. That work was the
next milestone (M3.6); 7.2 reports it.

### 7.2 Firecracker as the monitor

*Added 2026-12-25. Everything above this section was measured under QEMU.*

**What was built (ADR 0013).** `wasmbox run` starts the same unikernel and runtime, built
for Firecracker's memory layout, under Firecracker v1.19.0 run without its API: one
configuration file, no socket. The limits, the grants, the interpreter's metering and AOT
with the blessed runtimes all work under it. It is the default where it can run; a run
that cannot use it (no KVM, another architecture, a kernel of the user's own) falls back
to QEMU and says why in its result.

**Its confinement.** Three layers, none needing root:

- **A filter of WasmBox's in place of Firecracker's default**: 25 system calls on the main
  thread and 18 on a vCPU thread, where Firecracker's own list has 59. `ioctl` passes
  `KVM_RUN` on a vCPU thread and the console's size on the main one. No file can be
  opened, no socket made, no thread or process started, no executable memory mapped.
- **A Landlock jail** that holds Firecracker's own binary, its compiled filter, `/dev/kvm`,
  the CPU's description under `/sys`, the kernel, the initial disk image and the run's directory.
  Firecracker is one static binary, so nothing of `/usr`, `/etc` or `/proc` is in it.
- **The pre-exec filter** QEMU also has (no `connect`, no socket but a Unix one).

Firecracker's jailer, which is the tier 2 that 7 left open, is not used: it needs root
(ADR 0014). What that leaves open is named in the threat model (G2): on a host before
Linux 6.12, the Pi's 6.8 among them, an escaped Firecracker can signal the user's other
processes; a cold run's monitor has no memory cap; and the main thread's filter is installed just after the guest
is resumed, not before.

**Tests.** On the Pi under KVM every suite that starts its guests through `wasmbox run`
passes under Firecracker, the host-call corpus (840 guests) and the trap corpus (189
checks) among them. Not run on Firecracker's kernels: the W^X suite, the two suites that
feed crafted AOT files to the loader, and the pool's. The first three test guest code
that is the same in both builds, which is an argument and not a run. The filter's two
lists are pinned by a test that interprets the compiled programs for every call number.

**Speed and memory** (one manual run on the Pi, 15 rounds, medians, middle half in
brackets; `m2-coldstart-20261225T074428Z`; with the host's huge pages on, which is not
QEMU's default in the product):

| `wasmbox run hello.wasm`, shell to exit | Whole run | Monitor's part | Monitor's peak RSS |
|---|---|---|---|
| QEMU, cold | 462 ms [459–465] | 282 ms | 68.9 MiB (46.4 with huge pages off) |
| QEMU, pooled | 277 ms [273–279] | 97 ms | not measured per run |
| Firecracker, cold | 262 ms [257–263] | 82 ms | 11.2 MiB |

- With huge pages off for QEMU, the product's default, the order is the same: 471 ms
  cold, 283 pooled, 261 under Firecracker, and QEMU's peak is 46.4 MiB against 11.2.
- A cold Firecracker run ends 15 to 22 ms before a pooled QEMU run, with no slot held ready
  (27 MiB each) and none to refill (267 ms). So the product prefers cold Firecracker to a
  QEMU pool, and builds no Firecracker pool (ADR 0015).
- 169 ms of each row is the Python CLI before any monitor starts. Under Firecracker the
  CLI is now two thirds of a hello run.
- Computing is unchanged, as expected of the same guest under the same KVM: 4.201 s
  against 4.192 s on the compute loop (`m2-cpu-20261225T074220Z`).
- The limits end a run a little sooner: a timeout overshoots by 8.5 ms against 13, a CPU
  limit by 25 ms against 33 (`m3-limits-20261225T080159Z`).

**Attack surface** (section 7's method; one run on the Pi,
`m3-surface-fc-20261225T174404Z-31aec2a41ed2.json`):

| | QEMU | Firecracker |
|---|---|---|
| Calls allowed once the guest runs | 47 | 25 (18 on a vCPU thread) |
| `ioctl` requests allowed | 16 | 2 |
| Calls seen with the guest running, rare paths included | 34 (cold and pooled, AOT too, three days) | 19 (cold, interpreted, one day) |
| Devices in the guest's reach | 46, the interrupt controller among them (measured) | 5 emulated, plus KVM's interrupt controller and timer (read from source) |
| MMIO exits that reach the monitor, a run | 410 to 610 | 594 to 985 |

- **Smaller where it was hoped:** what is gone is what the product never used (the 30
  empty transports, the PCIe bridge, the flash, the firmware device). What remains: two
  disks, a serial port, a clock and a GPIO key. Firecracker's list is read from its
  source, not measured.
- **Not smaller in exits.** A guest makes more exits into Firecracker than into QEMU: on
  the three workloads both runs have, 937 against 610 (hello), 594 against 420 (the
  compute loop) and 660 against 556 (the flood). The counters and the days differ, and
  where the difference comes from was not looked for. Fewer exits was not shown; less
  code behind each exit is the claim, it rests on the device list, and it was not
  measured.
- **Two of the 19 calls** are Firecracker installing its main thread's filter after the
  guest has been resumed: the gap named above, seen in the trace.

**What this does not show.** The speed comparison is one module (hello), and the pooled
QEMU guest has more memory (256 MiB) than the cold ones (161 MiB). One host, one
Firecracker version, one day's trace: the
filter was drawn from the Pi's runs and eight reasoned calls, and a path the workloads
missed would kill an honest run. No escape from Firecracker was attempted. x86 was not
tried. The baselines' own surfaces are still unmeasured, so the table compares WasmBox
with itself.

## 8. Answer to the question, so far

- **Smaller:** yes on disk (31.7 MiB against 68 to 215 MiB for the isolated baselines), by
  a count that is not like for like (4.2; the size under Firecracker was not recounted). In
  memory, under QEMU, level with a microVM and above containers; under Firecracker the
  monitor peaks at 11.2 MiB for a hello run (7.2), a resident-set figure not comparable
  with the baselines' cgroup peaks.
- **Faster:** to start, comparable cold under QEMU and ahead when pooled; cold under
  Firecracker is ahead of the pool (262 ms end to end, 7.2), and was not run beside the
  baselines. To compute, no: interpreting
  is 22 to 25 times slower than a compiling runtime. Compiled ahead of time it is 16 to 22
  times faster than its own interpreter, about level with that runtime on one loop, and brings a
  compiler, a blessed list and compiled guest code into the trusted base.
- **Without compromising isolation:** not shown either way. Every check in the two corpora held
  (one other test failed once on a wrong assumption of its own, #199, since replaced); the
  parsers the attacker reaches gave the fuzzers nothing in the little time they had; the one
  component that did yield bugs is behind a rule that keeps attackers away from it, a rule the
  evaluation relied on and did not test. Against
  that: under QEMU the boundary process is large, with devices nobody uses, running as the
  user, under an allowlist only once the guest runs (7.1). Under Firecracker, the default
  since 25 December, it is small, with five devices and a 25-call list (7.2), still
  running as the user and a few days old in this role. A VM escape was neither attempted
  nor assessed under either.

## 9. Limits of this study

- **One machine.** Every performance number is from one Raspberry Pi 4, mostly one run per
  result; the fuzzing figures are from the development sandbox. No
  x86, no server-class ARM, no GICv3.
- **Fuzzing time** is minutes per target, plus one nightly run of 57 minutes. The week of
  nightly runs the plan set has only begun.
- **Not attempted:** a VM escape, attacks on KVM or the host kernel, side channels (the
  guest's clock resolves about 18 ns), speculative execution, denial of service against the
  host beyond the stated limits.
- **Not finished:** anything measured for the baselines' attack surface; the week of nightly fuzzing; G2 tier 2 (no jailer, no uid of its own: ADR 0012, 0014); the baselines comparison with Firecracker as WasmBox's monitor.
- **Firecracker** became the default on the last day of the work reported here: one version, one host, its filter drawn from one day's traces, its device list read and not measured.
- **The allowlist** was drawn from one host and one QEMU version, and is not in force under emulation, where most of the suites' development runs happen.
- **The threat model is a draft**, with fifteen stated gaps, most of them open.
- **Trusted without test:** the host kernel, KVM, firmware, Firecracker's release binary (pinned by checksum, not built here), the host's QEMU build (not
  pinned on the Pi), the user's own account.
- **The baselines comparison** is one run, taken before later changes to WasmBox's CLI, and
  compares subjects that are not built alike.
- **AOT** was measured on one loop per runtime, and its compiled code is trusted to carry
  its own bounds checks.
- **Confidential execution is out of scope.** Protecting the module from the host and
  proving which code ran (the draft milestone M4) needs hardware this study doesn't have:
  Arm CCA, or x86 SEV-SNP or TDX. The owner decided (2026-12-26) that Arm CCA would not be
  pursued beyond simulation, which gives no performance numbers. The Pi 4's TrustZone is
  no substitute: OP-TEE's own documentation calls its Raspberry Pi port not secure, the
  board lacking the hardware that protects secure memory
  (optee.readthedocs.io, "Raspberry Pi 3"), and the Pi's Cortex-A72 (Armv8.0) predates the
  secure world's virtualization (Armv8.4), so the unikernel's VM could not move there. It
  would also turn the sandbox around, putting hostile code beside software more privileged
  than the host's kernel. A WebAssembly runtime in TrustZone with remote attestation,
  built on WAMR and OP-TEE, exists already: WaTZ (Ménétrey et al., ICDCS 2022,
  arXiv:2206.08722).
- **Who wrote it:** WasmBox and this evaluation were written by an AI agent under a human
  owner's review. The independent reviews its process relies on were done by other instances of
  the same model: they are a second reading, not an outside audit.

## 10. Where the evidence is

| Claim | Evidence |
|---|---|
| Design decisions | `design/adr/0001` to `0015` |
| Threat model, gaps | `design/threat-model.md` |
| Performance | `bench/README.md`, `bench/results/*.json` |
| Corpora | `tests/security/traps/`, `tests/security/README.md` |
| Fuzz targets, findings | `fuzz/README.md`, `unikernel/patches/wamr-aot-bounds.patch`, `tests/security/aot/test_aot_loader.py` |
| Attack-surface method | `design/threat-model.md` section 9, `bench/m3_surface.py` |
| The allowlist, its tests and cost | `design/adr/0010-qemu-allowlist.md`, `tests/security/qemu/`, `bench/README.md` |
| The smaller machine, the Firecracker spike | `design/adr/0011-*.md`, `bench/fc_spike.py` |
| Firecracker as the monitor: decisions, filter, tests, numbers, surface | `design/adr/0013` to `0015`, `unikernel/fc-seccomp.py`, `tests/security/qemu/`, `bench/README.md`, `bench/m3_surface_fc.py` |
| Milestone reviews | `design/milestones/` |
