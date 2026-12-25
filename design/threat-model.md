# WasmBox: the guest threat model

Status: draft for review (#122), updated for AOT as shipped (#152). It is the threat model
ADR 0003 decision 3 and ADR 0009 decision 9 require before AOT ships. Each claim cites the code, test or ADR that backs it; a
claim nothing backs says so.

## 1. What WasmBox protects, and from whom

**The attacker** writes the module: any WebAssembly bytes, its argv, environment and stdin,
and the contents of the directories it is granted. Typically that is code an AI agent
generated, and the attacker may have steered the agent. The attacker knows WasmBox's code (the
repository is public) and can make the module adapt within a run: probe, time, retry.

**Who chooses the run's settings.** The caller's command line sets the grants (`--dir`), the
limits (`--memory`, `--cpu-ms`, `--fuel`, `--timeout`, `--max-output`) and the kernel. When
the caller is an agent the attacker can steer, the attacker may influence these too. WasmBox
doesn't second-guess them, except that it refuses grants that would expose its own state (G3,
#134).

**Assets**, in order:
1. **The host:** the user's files, processes and credentials, and what the host can reach on
   the network.
2. **WasmBox's own state:** the kernels, the build image, the pool's directory and socket, and
   (with AOT) the compile cache. Whoever writes these controls later runs.
3. **Other runs:** their inputs, outputs and grants, before, during and after this run.
4. **The result's integrity:** the status, output and files copied back are what the module
   produced inside its limits.
5. **The host's availability:** CPU, memory, disk and I/O stay within the limits the caller
   set.
6. **The caller:** what the module prints, and what it brings back through `:rw` grants,
   reaches the caller (often an agent) and the caller's files. See §5.

**Out of scope:**
- **Same-uid processes.** Anything running as the user who runs `wasmbox` is trusted. It can
  read the user's files, write any pool slot's disks (the pool hands both disks to any same-uid
  client, ADR 0006) and run QEMU itself.
- **The harness and CI** (ADR 0001).
- **The host kernel, KVM and the firmware**, which WasmBox relies on and doesn't test.
- **Two runs that cooperate** through covert channels.

## 2. The layers between the module and the host

From the module outward.

| # | Layer | What it enforces | Backed by |
|---|---|---|---|
| L1 | **WAMR's fast interpreter** (default) | wasm semantics: bounds-checked linear memory, typed calls, no access to native memory | WAMR 2.4.6, pinned (`unikernel/pins.sh`); behaviour tests (`unikernel/tests/`) |
| L2 | **The guest** (Unikraft, one address space, EL1) | the import allowlist; grants in ramfs; output only through framed records; `--memory`; fuel; W^X on WAMR's mappings | ADR 0004, 0005, 0007; `tests/security/wasi/`, `runio/`, `wx/`; `unikernel/tests/test_run.py` |
| L3 | **The VM** (KVM or TCG, QEMU's `virt` board) | the guest reaches only the board's devices (below), no network | ADR 0004; `wbcli.py` `qemu_command`; `tests/security/wasi/test_wasi.py` (no NIC) |
| L4 | **QEMU on the host** | seccomp on Linux (#126); on a Linux host, a Landlock and seccomp jail: a filesystem allowlist, no network, Unix connects or ptrace (#135); under KVM on arm64 Linux, from the guest's first instruction, a system-call allowlist that kills QEMU on a call outside it (#212, ADR 0010). Pool slots also get a cgroup (unless `--cgroup none`). Cold runs get `RLIMIT_CPU` and no core dump only with `--cpu-ms` | ADR 0006; `wbcli.py`, `wbjail.py`; `unikernel/tests/test_pool.py`, `tests/security/qemu/test_confine.py`, `tests/security/qemu/test_filter.py` |
| L5 | **Host-side limits and parsing** | `--timeout`, `--cpu-ms` (polled), the output disk's size; parse the output disk; validate copy-back | ADR 0004, 0005, 0007; `tests/security/runio/`, `limits/`, `wasi/test_grants.py` |

**Each layer and what breaking it gives.** Breaking L1 (a memory-safety bug in WAMR's
interpreter, loader or WASI layer) gives the module the guest. From there it bypasses every L2
control, including the output framing (below). L3, L4 and L5 are host-side, so they still hold.
Breaking L3 (a bug in QEMU's devices or KVM) gives the module QEMU's process on the host: L4
decides what that reaches. L5's limits are enforced by the host, so they hold even if L1 and L2
fall. Its parsers face hostile bytes whenever L1 has fallen.

### L1: the interpreter

The module's code is data WAMR's C code interprets. No JIT runs in the guest (ADR 0003 decision
2). WAMR's assertions stay on (M2 review, gap 7). The parsers that face attacker bytes are WAMR's
loader (the module), the guest's grant unpacker (`unikernel/app/uk_grants.c`, after the host's
`archive_check`), and WAMR's WASI layer. The loader and the unpacker have fuzz targets, run
for minutes so far; the WASI layer has the host-call corpus, not a fuzzer (G9).

### L2: the guest

- **Imports:** only preview1 minus `proc_raise`, checked at load. WAMR's socket extension,
  `wasi_unstable` and other module names are refused (ADR 0007 §1; `test_wasi.py`). The kernel
  has no socket syscall (`test_wasi.py`, a symbol check).
- **Files:** only the grants, copied into ramfs (ADR 0007 §2; `test_grants.py`).
- **Output framing:** the module's writes become stdout or stderr records, and the final
  status record is written once, by the guest (`unikernel/app/uk_runio.c`: `runio_status`).
  Status-shaped bytes in the output stay data (`test_runio.py`). This is what makes a result
  hard to forge, and it holds only while L1 and L2 hold (G8).
- **Memory:** `--memory` caps linear memory: initial (`test_runio.py`) and grown
  (`unikernel/tests/test_run.py`, `grow`).
- **Fuel** (`--fuel`, fuel kernel): a deterministic count of interpreter dispatches. It is not
  a CPU bound: host calls cost no fuel, and a bulk memory operation one dispatch whatever its
  size (ADR 0005; the CLI's help).
- **W^X:** WAMR's own mappings are never writable and executable at once. In the product kernel,
  `os_mprotect` never grants execute (`unikernel/app/uk_memmap.c`; `tests/security/wx/`). This
  gates WAMR's calls only: Unikraft's `mprotect` is linked in, and code reuse after a
  control-flow hijack can call it. A fault on executing heap memory is stopped by a Unikraft
  assertion, not a proper fault (M1 review, gap 1; G4).
- **Input checks:** the guest checks the input disk's header, table, argv and environment
  before it loads anything. It checks the tree region after parsing the module and checking
  its imports, but before running it (`uk_runio.c` `runio_init`; `main.c`; `test_runio.py`,
  `test_grants.py`). The host writes the input disk, not the attacker (§3).

### L3: the VM

The guest reaches the `virt` board's devices. Checked by dumping the device tree with the run's
flags (QEMU 10.0, `-machine virt,dumpdtb=...`):
- the two virtio-blk disks, on 2 of 32 virtio-mmio transports; the input disk is `readonly=on`
  at QEMU, which holds even when the guest bypasses its driver (ADR 0004's probe);
- the PL011 UART (the console);
- **also, built into the board:** a PCIe host bridge (ECAM config space, no device behind
  it), fw_cfg over MMIO, a PL031 RTC, a PL061 GPIO, CFI flash, a GICv2 with a v2m frame, the
  architected timer, the PMU and PSCI.

There is no network device (`-nic none`; `test_wasi.py`), display, monitor or USB.
`-nodefaults` removes default devices, not the board's own. The Pi runs QEMU 8.2 under KVM
with `-cpu host`, whose device tree wasn't dumped (G5).

The host reads the output disk only after QEMU has exited (ADR 0004). On the Docker fallback,
a normal exit returns after the container has exited; on a timeout kill, the CLI kills the
container and reads the disk through the bind mount without waiting for it to exit (G10).

### L4: QEMU on the host

- **Seccomp** on every run whose QEMU runs on Linux, cold or pooled, and on the Docker
  fallback (#126): `-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,
  resourcecontrol=deny`. It stops an escaped QEMU from spawning, changing privileges or
  scheduling. It doesn't stop it opening files or sockets: the jail below does.
- **The jail** (#135, `unikernel/host/wbjail.py`), on every run whose QEMU runs on a Linux
  host, cold or pooled, applied just before exec; a kernel without Landlock fails the run:
  - **Landlock:** QEMU reads and executes only its installation (`/usr`, `/lib`, `/lib64`,
    `/bin`, `/sbin`); reads `/etc`, `/sys`, `/proc/sys`, its own `/proc` entry,
    `/proc/{filesystems,meminfo,cpuinfo}`, `/dev/urandom`, the kernel and the initrd; reads
    and writes `/dev/kvm`, `/dev/null` and the run's directory, where it can write its disks
    and bind the pool's QMP socket but neither create nor remove a file. ABI 3 (6.2+) also
    denies truncating; ABI 4 (the Pi's 6.8) every TCP bind and connect; ABI 6 (6.12+) scopes
    signals and abstract Unix sockets. **Accepted:** `/etc` and `/sys` stay readable, and
    what QEMU reads it can write to the output disk, so to the caller.
  - **WasmBox's seccomp filter**, under QEMU's own: `connect()` fails (the network and Unix
    sockets: Docker's, ssh-agent's), `socket()` only for `AF_UNIX` (the pool's QMP socket,
    which QEMU serves), and `io_uring_setup`, `ptrace`, `process_vm_readv`/`writev` fail, and
    so do the metadata calls Landlock doesn't mediate (chmod, chown, utimes, xattrs, truncate
    by path). A foreign syscall ABI, x32 included, is killed.
  - Evidence: `tests/security/qemu/test_confine.py`, each escape failing with the errno of
    the layer meant to stop it; `unikernel/tests/test_pool.py` checks pooled QEMUs carry the
    filter. Building the jail costs about 1.3 ms a run on the Pi (median of 20, `test_confine`
    in the `kvm` job, 2026-12-19); its `preexec_fn` also costs Python's vfork fast path (fork
    instead).
  - **Not on macOS** (no Landlock or seccomp; a development host) **nor in the Docker
    fallback** (its own box, G10).
- **Pool slots:** a cgroup per slot with a memory ceiling and a pids limit (unless `--cgroup
  none`), PDEATHSIG (ADR 0006; `unikernel/tests/test_pool.py`), no core dump (`wbpool.py`
  `_slot_child`, untested). The cgroup bounds
  the guest. An escaped QEMU can rewrite its own limits or leave its cgroup (`wbpool.py`
  `Cgroups`). All slots share the pool's uid (G2).
- **Cold runs:** QEMU runs as the user. `RLIMIT_CPU` and no core dump apply only with
  `--cpu-ms` (`wbcli.py` `spawn`). Without it, a crash can dump a core holding guest RAM,
  grants included (G11). Cold runs have no memory cap besides guest RAM's size (G12).
- **The Docker fallback** (macOS, or no host QEMU; TCG only): Docker's namespaces and default
  seccomp profile, plus QEMU's own filter. QEMU runs as the user's uid, so without capabilities
  unless that is root. But it has no `--network none`, no memory or pids limit, and the image is built from the Dockerfile on first use and trusted
  by tag after that (G10).

### L5: host-side limits and parsing

- **Limits:** `--timeout` always; `--cpu-ms`, polled every 20 ms with `RLIMIT_CPU` as
  backstop where QEMU runs on Linux, whole-second `RLIMIT_CPU` alone on macOS and in the
  container (ADR 0005; `limits/test_cpu.py`); the output disk's fixed size caps output (ADR
  0004). By default only `--timeout` and `--max-output` (1 MiB) are set. A guest that writes an `exit` status and then spins is
  reported as `exit`: the status on the disk wins over a later timeout or CPU kill
  (`wbcli.py` `finish`).
- **Parsing:** `wbio.parse_output` reads the output disk; `wbio._extract` and the copy-back
  validator handle `:rw` archives. Copy-back refuses hostile archives (names, types, links,
  repeats, order, limits, truncation) and leaves the directory unchanged on any refusal
  (`test_grants.py`). `--dir-out-max` bounds each grant; the total is bounded by the output
  disk, and old and new trees coexist during the swap.
- **The tag is not a control.** It is a random id on the kernel command line for cold runs, and
  the slot id for pooled runs. The CLI uses it only to see that the guest booted
  (`wbcli.py` `Console`). It is visible in `/proc/<pid>/cmdline` to every host user, and to
  the guest.

## 3. Same-uid trust, and what follows from it

The CLI, the pool and the caller run as one user, and that user is trusted. So:
1. **The host builds what enters the guest.** The CLI writes the input disk; the pool hands
   both disks to same-uid clients only (`SO_PEERCRED`, a 0700 directory, a 0600 socket: ADR
   0006). The client trusts the pool's reply for the result, so a fake same-uid pool could
   forge one: same-uid trust covers that.
2. **The product CLI keeps one test hook that bypasses the host's packing:** `--rootfs` boots
   any initrd (documented, `wbcli.py`). `--input-disk`, which boots any input disk as is, is
   refused by the product CLI and taken only by the test launcher,
   `unikernel/tests/wasmbox-test` (#144, ADR 0009 decision 4;
   `tests/security/runio/test_runio.py`).
3. **The module must never write WasmBox's own state.** A `:rw` grant over a directory
   holding it, such as `--dir ~/.cache:rw` (the kernels live under it by default), would let
   copy-back rewrite a kernel, the CLI's own code, the pool's directory or a future AOT cache.
   The CLI refuses such a grant (G3, #134: `wbcli.py` `refuse_state`;
   `tests/security/wasi/test_state.py`).

## 4. AOT: what changes

ADR 0009 (accepted) as shipped (#144 to #152): blessed runtimes (CPython, QuickJS;
`unikernel/blessed.json`) run AOT by default, from pinned `.aot` files built in CI and checked
by digest before every boot (#168); any other wasm is AOT only with `--aot`, compiled by the
CLI (#163). In a blessed run LLVM never sees attacker-chosen wasm and the native code is fixed,
but the first point below still applies: a script that takes control inside its runtime is
contained only by the checks compiled into that fixed code. The other points apply in full to
`--aot`, and to a blessed run once such a check is missing. With AOT:

- **L1 disappears.** The module runs as native code `wamrc` and LLVM 19 produced. What keeps it
  inside its linear memory is the code they emitted: bounds checks (`--bounds-checks=1`;
  WasmBox has no guard pages), stack checks, indirect-call type checks. A bug that drops one
  gives the module the guest at EL1. What is tested (`tests/security/aot/test_blessed_suites.py`,
  #152): blessed CPython and QuickJS keep the interpreted suites' properties (WASI surface,
  grants and copy-back, which follows only an exit, output caps and framing, `--memory`,
  `--cpu-ms`, `--timeout`). A crafted CPython code object that reads a pointer 2 GiB past
  its constants, outside linear memory, traps on the bounds check, never on CPython's own
  abort. (A stray read that stays inside linear memory may trap on a later check or end as
  a clean exit, by what lies there: #199. It stays the module's own memory either way.) Recursion past the
  native stack, in Python, in C or in QuickJS, traps on the stack check. These are
  samples of the checks working, not a proof that none is missing: G8 stands.
- **The trusted base grows** by LLVM's code generation, `wamrc` and their build. `wamrc` also
  parses hostile wasm on the host, so it runs contained: its own Landlock and seccomp jail,
  an allowlist of the syscalls a compile makes, no threads, rlimits, killed with the CLI
  (ADR 0009 decision 6; #162, `tests/security/aot/test_wamrc.py`). A blessed run never runs it.
- **The runtime can't verify how an `.aot` was compiled.** ADR 0009 answers with provenance,
  now built:
  - the CLI compiles with fixed flags from a pinned `wamrc` bundle (decision 5, #161);
  - only its output, from the per-user cache (0700, entries re-hashed on every read, #163),
    or a pinned blessed `.aot` reaches an AOT guest;
  - the test launcher's crafted disks never boot on the aot kernel, which takes only marked
    disks (decisions 3 and 4, #154 to #156);
  - the blessed list is protected, read from the CLI's code tree, and each `.aot` is opened
    without following links and hashed, those bytes packed (decision 11, #165, #168);
  - `:rw` grants over the cache, the blessed files and the list are refused (G3).

  The guest checks nothing itself beyond the mark, the `.aot` magic and its loader patch's
  refusals (XIP, no relocations). Execute is granted once per guest, only during the load,
  then sealed (decision 8, #157): hygiene against WAMR bugs, not against code reuse.
- **L2 no longer binds the module's own code.** It can rewrite page tables, clear `WXN`, call
  `mprotect`, skip WASI and write the output disk directly, status record included. Each guest
  is used once (ADR 0006), so the guest itself doesn't outlive the run. **What does outlive it**
  is its output, which reaches the caller, and its `:rw` copy-back, which follows a forged
  `exit`. Then only the host's validator stands (G8).
- **L3 faces the module directly.** Interpreted, reaching a device needs an L1 break first;
  with AOT it is ordinary code. The module can:
  - drive every device in §2 L3: virtio-blk descriptor chains, the empty virtio-mmio
    transports, fw_cfg, the PCIe bridge's config space, flash, RTC, GPIO;
  - issue HVC and PSCI calls, including `SYSTEM_OFF` and `SYSTEM_RESET` (which end QEMU at
    will under `-no-reboot`), cache maintenance, and system-register accesses KVM traps;
  - read the virtual counter and the PMU, and build speculative-execution gadgets on the A72
    (Spectre v2 and BHB, speculative store bypass).

  So L4 matters more: G2 tier 1 (#135, the QEMU jail on Linux hosts) shipped before blessed
  runtimes became AOT by default; tier 2 is M3's.
- **Fuel has no meaning:** WAMR meters only the interpreter. `--cpu-ms` and `--timeout`
  remain.

## 5. What reaches the caller

- **Output:** stdout and stderr reach the caller's terminal raw, escape sequences included
  (`wbcli.py`); the console tail and `--console` file carry module-influenced text into the
  JSON and onto disk. For an agent caller, all of it is untrusted input, a prompt-injection
  channel. WasmBox doesn't sanitise it.
- **Copy-back:** a `:rw` grant brings back the module's files, execute bits kept. On a source
  tree that includes `.git/hooks`, `Makefile` or `.envrc`: code the host may run later. Names
  that collide on a case-insensitive or normalising filesystem (APFS) fail closed (`O_EXCL`).

## 6. Controls and evidence

| Threat | Control | Evidence |
|---|---|---|
| Module reads or writes host files | no filesystem but copied grants; read-only grants unchanged; copy-back validated | `wasi/test_grants.py` |
| Module reaches the network | no NIC, no socket syscall, socket imports refused | `wasi/test_wasi.py`; `-nic none` |
| Module calls an unlisted host function | import allowlist at load | `wasi/test_wasi.py` |
| Module exhausts host memory | `--memory`; guest RAM sized per run; pool slot cgroups | `runio/test_runio.py`; `unikernel/tests/test_run.py`; `unikernel/tests/test_pool.py` |
| Module exhausts host CPU | `--cpu-ms`, `--timeout` (fuel counts dispatches, not CPU) | `limits/test_cpu.py`; `pool/test_slots.py` |
| Module fills the host disk | fixed-size output disk; copy-back bounded per grant | ADR 0004; `wasi/test_grants.py` |
| Module forges its result | output framing; status written once by the guest; parsed after exit | `runio/test_runio.py` (holds while L1 holds: G8) |
| A run sees an earlier run's data | each guest and slot used once; fresh disks; `:rw` writes don't reach the next run | `pool/test_slots.py` |
| Native code injected through a WAMR bug | W^X on WAMR's mappings | `wx/test_wx.sh` |
| An escaped QEMU | seccomp on Linux; pool: cgroup | `unikernel/tests/test_pool.py`; reaches files and network anyway (G2) |

## 7. Gaps and accepted risks

- **G1. Seccomp on cold runs:** closed (#126, PR #128).
- **G2. An escaped QEMU runs as the user (cold) or the pool's uid (pooled).** Tier 1 (#135):
  on a Linux host the jail (§2 L4) confines it to its allowlist, with no network, Unix socket
  connects, ptrace, or changes to the user's files' metadata. Tier 1 left five things:
  `kill()` on the user's processes and datagrams to abstract Unix sockets below Linux 6.12; a
  datagram to a Unix datagram socket it can name by path (`sendto` needs no connect); `stat()`
  of any path (what exists, sizes); what its allowlist holds (`/etc`, `/sys`, its own disks);
  the cgroup, which doesn't hold it. Under KVM, once the guest runs, the system-call list
  (ADR 0010) closes three of them, each probed against the kernel in
  `tests/security/qemu/test_filter.py`: signals (`kill`, `tkill` killed; `tgkill` only on
  itself), datagrams (no `socket`, no `sendto`), leaving the cgroup (nothing opened for
  writing). **Still open there:** `stat()` of any path (the list lets `newfstatat` with
  `AT_EMPTY_PATH` through for older glibc's `fstat`, and with a path that is a `stat`);
  reading what Landlock allows (`/etc`, `/sys`, `/usr`, its own disks), and read locks on
  those files (`fcntl`); the host kernel through the 47 calls allowed. `sendmsg` to a named address would pass the list on a
  datagram socket: QEMU holds none and can make none. **Open as before** where the list is
  not in force: emulation, and the time before the first `KVM_RUN`. Tier 2 (a uid per slot
  or namespaces, which need root) is not built for QEMU (ADR 0012, accepted 2026-12-24); the
  question goes to Firecracker's jailer (#239). macOS and the Docker fallback have no jail.
  **Under Firecracker** (ADR 0013; the default where it can run: arm64 Linux with KVM) the jail is shorter:
  Firecracker is one static binary, so its Landlock list holds itself, `/dev/kvm`,
  `/sys/devices/system/cpu`, the kernel, the initrd and the run's directory, and nothing
  of `/usr`, `/etc` or `/proc` (`tests/security/qemu/test_confine.py` probes it with
  Firecracker itself). Reading `/etc` and `/usr` is closed there; `stat()` of any path is
  not. Its system calls are limited by a filter of ours in place of its default
  (`unikernel/fc-seccomp.py`, given with `--seccomp-filter`): Firecracker's own rules for
  the 25 calls its main thread and the 18 its vCPU thread are left with once the guest
  runs (those the Pi's trace saw then, and eight reasoned ones), and no other. An escaped guest holding Firecracker can then open no file, make no
  socket, start no thread or process, map no executable or file-backed memory, and of
  `ioctl` reach only `KVM_RUN` and the console's size. Firecracker's default allows 59 calls, sockets and `io_uring` among them. The lists
  are pinned by `tests/security/qemu/test_filter.py` (every call number interpreted against
  the compiled programs, and the kernel on a child under each), so a wider filter needs a
  signed change; on the Pi the run suite passes under it (90/90). **Left open, without root
  (ADR 0014, option A accepted)**: on a host before Linux 6.12 a compromised Firecracker
  can signal the user's other processes (`tkill` with `SIGABRT` or signal 35; from 6.12
  the jail's Landlock scope refuses it); a cold run's monitor has no memory cap; the main
  thread's filter is installed just after the guest is resumed. Closed by limits: no core
  of guest memory, to a file or a piped handler (a core limit of 1 byte, for QEMU on the
  host too; not where the host's hard limit is already 0, where only QEMU's
  `dump-guest-core=off` holds),
  and no file grown past the output disk's size (`RLIMIT_FSIZE`).
- **G3. Grants over WasmBox's own state** (#134). The CLI refuses a `:rw` grant that is, holds
  or lies in WasmBox's code (`unikernel/`), the work directory and the default one, or the
  CLI's bytecode cache if `PYTHONPYCACHEPREFIX` moves it; one that is or holds the kernel's or
  initrd's directory; and any grant reaching the pool's directory (with `--pool`). Compared by
  device and inode of real paths, and a kernel, initrd or socket given through a symlink counts
  as given and as resolved. The AOT cache is on the list (#163: `:rw` only; a read-only grant
  can't change what boots), and the blessed `.aot` files and their list are covered by the work
  directory and the code tree (#151). Left:
  - a pool the run doesn't name, and a cold run's temporary directory (a random name), aren't
    known to the check;
  - code outside WasmBox that later runs execute (`python3`, QEMU and Docker on `PATH`, the
    user's site-packages) isn't WasmBox's state: a `:rw` grant over it is §5's copy-back
    risk, the caller's choice;
  - `--console` and `--json` write where the caller says, guest output included;
  - copy-back re-checks only that the grant is still a directory, not that it is the same one:
    a same-uid process retargeting a parent symlink mid-run could redirect it (trusted, §3;
    hardening left).
- **G4. W^X on heap memory rests on an assertion** (M1 review, gap 1). Assertions stay on; an
  upstream report is on hold (Erika).
- **G5. The host's QEMU, kernel and firmware aren't pinned by WasmBox.** They come from
  Ubuntu's updates. (The Docker fallback's QEMU is pinned, in `unikernel/Dockerfile`.) `wasmbox run` results don't record QEMU's version; only the benches do.
- **G6. Side channels.** Concurrent runs share the Pi's cores and caches. The guest's clock is
  Unikraft's generic timer, about 18 ns on the Pi's 54 MHz counter, interpreted or not; with
  AOT, the PMU too. WasmBox relies on the host kernel's and firmware's mitigations and hasn't
  assessed them.
- **G7. `sock_recv`/`sock_send` buffers** (ADR 0007, accepted): a module can ask the guest for
  up to 4 GiB per call; the allocator refuses more than free RAM. It stays inside the VM.
- **G8. A broken L1 forges the result.** Any WAMR memory-safety bug, even data-only, can write
  the status record and make copy-back follow. With AOT, every module has that power. The
  caller must treat status, output and copied-back files as the module's claim.
- **G9. The parsers of attacker bytes are fuzzed only briefly** (M3, `fuzz/README.md`).
  Targets exist for WAMR's two loaders, the guest's input-disk parser and grant unpacker, and
  the host's output parser and copy-back extractor. Budgets so far are five to thirty
  minutes a target; the nightly job (#185, 57 minutes a night, first run 2026-12-23, nothing
  found) is what turns that into continuous running.
  Found: seven unchecked fields in WAMR's AOT loader, one of them a write past a table's
  storage at instantiation. No attacker reaches that loader (the host compiles, the file is pinned, or it comes from the
  per-user cache, re-hashed on read: ADR 0009), so the seven checks WasmBox now carries
  (`unikernel/patches/wamr-aot-bounds.patch`, `tests/security/aot/test_aot_loader.py`) are
  defence in depth; the loader is not hardened against hostile files, and the rule that
  keeps attackers from it is load-bearing. Nothing found in the interpreter's loader, the
  guest's parsers or the host's. Not fuzzed: `wamrc`, which parses the module on the host
  inside its jail; WAMR's WASI layer (the host-call corpus covers
  it case by case), the interpreter itself, the kernel command line's parser.
- **G10. The Docker fallback** (§2 L4): the container has network and no memory limit; on a
  timeout kill the CLI reads the output disk without waiting for the container to exit; the
  image is trusted by tag.
- **G11. Cold runs without `--cpu-ms` can dump core**, and a core holds guest RAM and grants.
- **G12. No host memory cap on cold runs** beyond guest RAM's size. `run_ram_mib` compares one run
  with `MemTotal`, ignoring other runs. The pool's check counts `size` slots, while up to twice
  that many QEMUs can live at once while slots are replaced.
- **G13. Entropy.** `random_get` is Unikraft's CSPRNG, seeded once from the device tree's
  `rng-seed`, which QEMU fills (ADR 0006; seen in the dump above, QEMU 10.0). On the Pi's QEMU
  8.2, `pool/test_slots.py` sees `random_get` differ between pooled runs; its device tree
  wasn't dumped. What happens when a QEMU provides no seed isn't stated.
- **G14. No I/O rate limit.** A guest can re-read or rewrite its disks within `--timeout`: SD
  card wear and contention on the Pi.
- **G15. Pool disk caching.** The client writes `in.img` while QEMU already has it open. ADR 0004
  lists stale reads after the host rewrites a disk as untested.

## 8. What would change this model

- **A new blessed runtime**, or a new `wamrc`, LLVM or flag: new fixed native code at EL1 for
  every run of that wasm. It takes Erika's signature (the list is protected), and the issue
  that adds it should rerun `test_blessed_suites.py`'s adversarial cases against it.
- **A remote client of the pool**, or disks built by anyone but the user: same-uid trust (§3)
  no longer covers the disk's writer. That needs a MAC on the input disk (ADR 0009,
  Alternatives).
- **Snapshots** (ADR 0006 option A): a restored guest would share state between runs.
- **Any new device** in the guest: more L3 surface.

## 9. Attack surface: how it is measured (M3, #186)

The layers above say what stands between a module and the host. This section says how much
of the host each sandbox leaves in reach, in terms that can be measured the same way for
WasmBox and for the baselines (#187). It counts interfaces; it doesn't weigh them. A
sandbox with fewer reachable system calls isn't thereby safer than one with more: the table
is a description to read beside the layers, not a score.

**The subject's boundary process** is the host process that hostile code talks to once it
has left its own address space: QEMU for WasmBox, the runtime itself for iwasm and wasmtime
run natively, the container's processes for Podman, the Sentry and Gofer for gVisor, the
VMM for Firecracker.

For each subject, three things:

1. **The host system calls in reach.**
   - *By policy:* the filter in force on the boundary process, and whether it is an
     allowlist (what it names is all there is) or a denylist (everything else is open).
   - *Observed:* the system calls the boundary process makes while it serves a fixed set of
     workloads, from `strace -f`: the set, the counts, the `ioctl` requests, and the calls
     the filter refused. For a VM the calls are split at the first `KVM_RUN`: before it, no
     guest code has run. What is observed is a lower bound on what hostile code can make the
     process do, and an upper bound on what the workloads need.
   - *Workloads:* a module that exits, a compute loop, a flood past the output cap, writes
     into a read-write grant, a trap, a run stopped by its CPU limit; interpreted and AOT.
2. **The devices the guest sees** (VMs): the device tree of the machine as the product
   starts it, and the regions of guest memory the VMM emulates. Each is a way into the VMM's
   code or the kernel's. Asked of QEMU itself over QMP (`info qtree`, `info mtree -f`), not
   read off the command line: the machine type brings devices nobody asked for.
3. **The VM exits a guest causes** (VMs, KVM): KVM's own counters for the VM and its vCPU
   after a workload, by class, from QMP `query-stats`. No root, no debugfs.

`bench/m3_surface.py` measures WasmBox's rows, cold and pooled, and writes
`bench/results/m3-surface-*.json` (`bench/README.md`). It needs `strace` on the host and
nothing else new; Erika runs it on the Pi (`design/erika.md` 6h).

### WasmBox's rows

From the code and from the script's run on the Pi under KVM, 2026-12-22 (QEMU 8.2.2,
`bench/results/m3-surface-20261222T201138Z-c74f70a12a62.json`).

- **By policy:** two denylists. QEMU's own (`-sandbox on,obsolete=deny,
  elevateprivileges=deny,spawn=deny,resourcecontrol=deny`) and the jail's (`wbjail.py`:
  `connect`, `ptrace`, `process_vm_*`, the metadata calls, `io_uring_setup`; `socket` for
  `AF_UNIX` only; a foreign ABI is killed). Every other system call the kernel has is open
  to QEMU. Landlock, not seccomp, is what limits the files. This is the weak point of the
  row: gVisor's Sentry and Firecracker run under allowlists (read from their
  sources: "The baselines, by policy" below).
- **Observed, system calls:** 48 distinct over the six workloads, cold, the same set
  interpreted and AOT. Split at the first `KVM_RUN`: 43 while QEMU sets up (42 with AOT),
  and **24 while the guest runs**: `ioctl`, `ppoll`, `futex`, `read`, `write`, `readv`,
  `writev`, `pread64`, `preadv`, `pwrite64`, `fdatasync`, `openat`, `close`, `fcntl`,
  `eventfd2`, `mmap`, `mprotect`, `madvise`, `getpid`, `tgkill`, `rt_sigprocmask`,
  `rt_sigreturn`, `clock_nanosleep`, `exit_group`. An allowlist for the guest's lifetime
  would be about that long; nobody has written or tried one. A pooled slot adds ten over
  its whole life, all for its QMP socket and the slot's exit (`socket`, `bind`, `listen`,
  `accept4`, `sendmsg`, `recvmsg`, `getsockname`, `getpeername`, `unlinkat`, `exit`), and
  has 27 while the guest runs. The filters refused `io_uring_setup` and `clone3` (ENOSYS:
  QEMU falls back), and Landlock refused, in a pooled slot that exits by itself, the
  `unlinkat` of its QMP socket.
- **Observed, KVM:** 27 distinct `ioctl` requests over a run, all but the terminal's
  two on KVM's descriptors; `KVM_RUN`, `KVM_IRQ_LINE` and register accesses make up the
  count. The script doesn't split them at the first `KVM_RUN`. strace 6.8 leaves two requests undecoded and can't tell two apart; the
  JSON has them as printed.
- **Observed, exits:** a run that ends by itself causes 720 to 950 VM exits. 410 to 610 of
  them are MMIO exits to QEMU, the ones that reach its device emulation; 250 to 320 are
  MMIO handled in the kernel (the GIC); one is the hypercall that powers the guest off. AOT lowers the totals by 1 to 2%.
- **Devices:** the product asks for two `virtio-blk` disks and a serial port, with
  `-nodefaults` and no NIC. The `virt` machine still gives the guest 46 devices and, before `highmem=off` (below), 47
  emulated regions (the same counts on the Pi's QEMU 8.2 and the build image's 10.0): 32 `virtio-mmio` transports (30 empty), a PCIe host bridge with its
  configuration space and windows, two flash banks, `fw_cfg`, the PL011 UART, a PL031 clock,
  a PL061 GPIO with its power key, and the GIC. The product needs the disks, the UART
  and the GIC (what else Unikraft's platform code probes isn't measured here). The rest is
  QEMU code a hostile guest can drive for nothing in return.
- **What was trimmed, and what stays (ADR 0011, #213):** `virt`'s options remove one region
  and no device: the product now runs with `highmem=off` (no PCIe window above 4 GiB) for
  guests up to 3 GiB of RAM (about `--memory` 1.5 GiB), one region fewer: 46 where there were 47, measured on the Pi's QEMU 8.2
  (`bench/results/m3-surface-20261223T214341Z-365101d5c7e3.json`: one `gpex_mmio_window` region, two before) and under emulation on QEMU 10.0. Stock QEMU builds the rest into the board whatever the
  command line says. The residue, by name, none of it needed by a boot and a run (traced
  under emulation): the 30 empty `virtio-mmio` transports (each answers the kernel's probe
  with zeros), the PCIe host bridge (configuration space, a 32-bit window and an I/O
  window, no device behind it, and no PCI in the kernel), `fw_cfg`, the two flash banks (never written),
  the PL061 GPIO and its power key, and the GIC's v2m frame. The PL031 clock is accessed
  three times at boot (two reads, one write). Removing these takes another machine model, not an option: ADR 0011's
  Firecracker spike was the next step, and Firecracker is now the default where it runs
  ("WasmBox's rows under Firecracker" below).

### WasmBox's rows under Firecracker (M3.6, #242)

Since ADR 0013 and 0015 the boundary process is Firecracker v1.19.0 wherever it can run
(arm64 Linux with KVM), and QEMU elsewhere, or when `--monitor qemu` asks for it (a pool
is QEMU's; under the default a run that names one goes cold under Firecracker). The same method, with two
differences: Firecracker is run without its API, so it has no monitor to ask, and its
devices are read from its source at the pinned version while its exits come from its own
metrics file. From the Pi under KVM, 2026-12-25, main at `31aec2a`
(`bench/results/m3-surface-fc-20261225T174404Z-31aec2a41ed2.json`, `bench/m3_surface_fc.py`):
six common and eleven rare workloads, cold and interpreted, every one ending as it should.

- **By policy:** an allowlist per thread kind, WasmBox's in place of Firecracker's default
  (`unikernel/fc-seccomp.py`), default action: a trap, on which Firecracker's own handler
  exits. 18 calls on a vCPU
  thread, where `ioctl` passes `KVM_RUN` and nothing else; 25 on the main thread, where
  `ioctl` passes the console's size (`TIOCGWINSZ`) and nothing else; 25 distinct in all.
  No `openat`, no `socket`, no `clone`, no `execve`, no executable or file-backed mapping.
  Under it, WasmBox's pre-exec filter and the Landlock jail (L4, G2).
- **Observed, system calls:** 42 distinct over a run: 36 while Firecracker sets up and
  **19 while the guest runs**. Two of the 19 (`prctl`, `seccomp`, once a run) are
  Firecracker installing its main thread's filter: without its API it resumes the guest
  first and installs that filter before it enters its event loop (`src/firecracker/src/main.rs`,
  `run_without_api`). The other 17 are all in the list; eight of the list's 25 were not made
  with the guest running (`brk`, `clock_gettime`, `fsync`, `madvise`, `mmap`, `mremap`,
  `restart_syscall`, `sched_yield`: the reasoned ones; four of them, `fsync`, `mremap`,
  `restart_syscall` and `sched_yield`, not at any time). The rare workloads added no call to the common ones'
  set. No call was refused.
- **Observed, KVM:** with the guest running, two `ioctl` requests: `KVM_RUN` and
  `TIOCGWINSZ`. QEMU's list holds 16.
- **Devices** (read, not measured): Firecracker emulates five for WasmBox's configuration:
  two virtio-mmio block devices (the input disk, read-only, and the output disk), a serial
  port, a PL031 clock and a PL061 GPIO with its key. The interrupt controller, the timer
  and PSCI are KVM's, in the kernel. VMGenID and VMClock are guest memory and an
  interrupt, with no emulated register. No PCI, `fw_cfg`, flash, empty transport, network,
  balloon, vsock or entropy device. QEMU's `virt` gives 46 devices. The device list rests on a reading of Firecracker's source, which is not in this
  repository (the files are named in the result). The metrics show the runs touching the
  two disks and the serial port; no counter of the clock's or the GPIO's was non-zero,
  which doesn't show the guest left them alone.
- **Observed, exits:** a run that ends by itself causes 594 to 985 MMIO exits that
  Firecracker's vCPU thread handles (298 to 489 reads, 296 to 496 writes), by its own
  count. Under QEMU the same class was 410 to 610, by KVM's count. On the three
  workloads both files have, Firecracker is higher each time: hello 937 against 610, the
  compute loop 594 against 420, the flood stopped at its cap 660 against 556. **So
  Firecracker does not lower the number of exits that reach the monitor; on these runs it
  is 1.2 to 1.5 times QEMU's.** Where the difference comes from wasn't looked for: the
  serial port takes 112 to 219 writes a run by Firecracker's counter and the disks 25 to
  77 requests, and QEMU's were not counted by device. What Firecracker should lower is
  the code those exits can reach, five devices' against the board's; that follows from
  the device list and was not measured. The figures are not like for like (two counters,
  two days), and exits KVM handles in the kernel aren't in Firecracker's metrics at all.
  The run killed at its CPU limit left no counters: Firecracker writes them when it ends
  by itself.
- **What the trace doesn't show:** which thread made which call (the script doesn't split
  by thread, so the per-thread lists are checked by `tests/security/qemu/test_filter.py`,
  not here); AOT (the same monitor, another guest kernel); a pool (there is none under
  Firecracker). What is seen is a lower bound on what hostile code can make Firecracker do.

Before and after, for the product's default on a host with KVM:

| | QEMU (22 and 23 December) | Firecracker (25 December) |
|---|---|---|
| Filter once the guest runs | allowlist from the first `KVM_RUN`: 47 calls, two more answered with an error | allowlist: 18 calls on a vCPU thread; 25 on the main thread, from just after the guest is resumed |
| Filter before that | two denylists | WasmBox's pre-exec denylist; the vCPU thread's list from that thread's start |
| `ioctl` requests allowed | 16 | 2 |
| Calls seen with the guest running | cold: 24 on the common workloads; 34 over three days with the rare paths, pooled runs and AOT; 32 under the list | cold, interpreted, one day, rare paths included: 19 (17 without the filter's installation) |
| Devices in the guest's reach | 46, the interrupt controller among them (measured) | 5 emulated, plus KVM's interrupt controller and timer (read) |
| MMIO exits to the monitor, a run | 410 to 610 (hello 610) | 594 to 985 (hello 937) |
| Files readable by an escaped monitor | its installation (`/usr`, `/lib`, `/bin`), `/etc`, `/sys`, parts of `/proc`, the kernel and initrd, its run's directory | itself, its compiled filter, `/sys/devices/system/cpu`, the kernel and initrd, its run's directory |

### The baselines, by policy (#187)

Read from each project's source at the version `unikernel/pins.sh` pins, for aarch64. Policy
only: none of these rows is measured yet, and a filter's length is not its strength.

| Subject | Filter on the boundary process | Calls in reach | `ioctl` | Executable mappings |
|---|---|---|---|---|
| WasmBox (QEMU), while it sets up | two denylists, and Landlock for files | everything not named; 48 seen | any request | allowed |
| WasmBox (QEMU), from the first `KVM_RUN` (#212; KVM on arm64 Linux) | an allowlist over the two denylists, default: the process is killed | 47, and two answered with an error number | 16 named requests | none: no `PROT_EXEC`, no file mapping |
| Firecracker v1.19.0, its default filter | allowlist per thread kind, default: the process exits | 59 in all (VMM thread 59, vCPU threads 29, API thread 33) | named requests only: 11 on a vCPU thread, 41 on the VMM thread | every `mmap` and `mprotect` rule excludes `PROT_EXEC` |
| WasmBox (Firecracker, the default where it runs; M3.6) | WasmBox's allowlist per thread kind in place of Firecracker's, default: a trap, and the process exits | 25 in all (main thread 25, vCPU thread 18, no API thread) | `KVM_RUN` on a vCPU thread, `TIOCGWINSZ` on the main thread | none: no `PROT_EXEC`, no file mapping |
| gVisor 20261214.0, Sentry | allowlist, default: the process is killed | 59 at the least; 66 as the bench runs it (systrap, no host network); 82 with a writable host filesystem | 11 terminal requests, 3 more with systrap | a deny rule ahead of the allowlist kills `PROT_EXEC` |
| gVisor, its Gofer | allowlist, as above | 42 to 66 with the host filesystem access given | none at all | as the Sentry |
| iwasm, wasmtime | none | everything | any | allowed |
| wasmtime in Podman | the runtime's default seccomp profile | not read | not read | not read |

- **Firecracker** (commit `2877ca69`, `resources/seccomp/aarch64-unknown-linux-musl.json`):
  the filter is compiled into the binary and installed by Firecracker itself, with or
  without the jailer; the bench runs it without. `socket` is `AF_UNIX` stream only; `clone`
  is limited to thread flags. The jailer adds a mount namespace with `pivot_root`, a uid and
  gid, cgroups, resource limits and optionally PID and network namespaces
  (`src/jailer/src/`): the equivalent of G2 tier 2, which WasmBox doesn't have.
- **gVisor** (commit `f1cf95c5`, `runsc/boot/filter/config/`, `runsc/gofer/fs/filter/config/`):
  the count depends on the platform (systrap adds 5 calls, among them `ptrace` of its own
  children), on host networking (9 more, `socket` among them; none without it) and on host
  filesystem access (up to 16 more). Which filesystem level `runsc do` ends up with wasn't
  traced. GPU and other proxies add rules that weren't read.
- **Reading it.** On filter policy WasmBox is the weakest of the three isolated subjects
  read: the other two name what their boundary process may call, restrict `ioctl` to named
  requests and forbid new executable memory; WasmBox does none of the three. The Pi's run
  shows the gap isn't one of need: QEMU makes 24 distinct calls while the guest runs, fewer
  than either allowlist holds. An allowlist for QEMU installed at the first `KVM_RUN`, with
  `ioctl` limited to the requests seen, is the follow-up this table argues for.
- **Since (#212, ADR 0010):** that allowlist is built and on by default where it applies
  (host QEMU under KVM on arm64 Linux): the calls of three traced Pi runs, rare paths
  included, with their arguments, plus 14 calls and five `ioctl` requests added by reasoning. Every suite the Pi runs on a
  push passed both ways, without it and under it (main at `b7a7038`). What it does not
  cover: QEMU's set-up, before the first `KVM_RUN`, still runs under the denylists alone;
  emulation and macOS have no such filter; and three runs' calls are no proof that a fourth shows nothing new.
- **Measured under it (#212):** the surface script ran on the Pi with the list on
  (`bench/results/m3-surface-20261223T214341Z-365101d5c7e3.json`, main at `365101d`): every run ended as it
  should, so no call QEMU made with a guest running was outside the list. 32 of the list's
  49 names were seen, rare paths included; 17 were never used in those runs (`brk`,
  `clock_gettime`, `clock_nanosleep`, `clone3`, `fstat`, `fsync`, `getrandom`, `gettid`,
  `lseek`, `nanosleep`, `newfstatat`, `preadv2`, `pwritev2`, `readv`, `restart_syscall`,
  `sched_yield`, `sigaltstack`): mostly the ones added by reasoning, kept so that a libc or QEMU
  path the traces missed does not kill a run. The manual run of the same day put the
  host-call corpus (840 checks) and the bench jobs under the list, all passing. Its cost on the Pi,
  one commit (`bench/README.md`): about 14 ms on a cold run (3%), about 7 ms on a pooled one, no memory.
- **Not compared:** the devices and exits the baselines give their guests, and anything
  observed of them. gVisor has no VM devices at all. Firecracker's device set was counted
  since, for WasmBox's own configuration of it ("WasmBox's rows under Firecracker" above),
  not for the bench's Firecracker baseline, which boots Linux with other devices.
