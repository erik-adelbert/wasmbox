# ADR 0010: an allowlist of system calls for QEMU once the guest runs

- Status: accepted (Erika, 2026-12-23: "adr 10: yes")
- Date: 2026-12-23
- Deciders: Erika
- Issue: #212 (milestone M3.5)
- Evidence: `bench/results/m3-surface-20261222T201138Z-c74f70a12a62.json` (the Pi, KVM);
  a spike in the development sandbox (emulation only, below); `design/threat-model.md`
  section 9; `report/wasmbox-tr.md` section 7.

## Context

A guest that escapes becomes QEMU. Two seccomp filters stand between QEMU and the host
kernel, QEMU's own (`-sandbox on`) and `wbjail`'s, and both are denylists: every system call
they do not name is open, `ioctl` with any request, memory mappings with any protection.
Firecracker and gVisor's Sentry run under allowlists of 59 to 66 calls, with `ioctl` by
request and no new executable mapping.

The measurement says an allowlist can be short, if it starts late enough. On the Pi, QEMU
made 48 distinct calls over its life (58 pooled), but only 24 after its first
`ioctl(KVM_RUN)` (27 pooled). Before that call no guest instruction has run and QEMU has read
no byte an attacker chose: the kernel and the initrd are the host's, and the disks are raw.
So everything QEMU does only while starting (`execve`, `clone` for its first threads,
`socket`, `bind`, `listen`, `memfd_create`, `prctl`, `seccomp`, the loader's executable
mappings) can be closed for the whole time hostile code runs.

The difficulty: a seccomp filter can only be installed by the process itself, and QEMU has
no hook at its first `KVM_RUN`.

## Options

**A. An allowlist installed before `exec`, for QEMU's whole life.** `wbjail` builds it as it
builds today's filter. Pure Python, no new binary, the same under emulation.
It must allow everything QEMU needs to start: about 60 calls, `execve`, `clone`, `socket`
and `bind` (pooled), `prctl`, `seccomp` and executable mappings among them. Arguments can
narrow some (`socket` to Unix stream sockets, `tgkill` to itself). It closes roughly 300
calls QEMU never makes, and leaves open most of what an escaped QEMU would want.

**B. A small library preloaded into QEMU that installs the allowlist at the first
`KVM_RUN`.** The library (C, about 100 lines) wraps `ioctl`; on the first `KVM_RUN` it calls
`seccomp` with the filter the launcher prepared, synchronised over every thread
(`SECCOMP_FILTER_FLAG_TSYNC`), then makes the call. The filter stacks on the two existing
ones, which stay. Since nothing hostile has run before the trigger, the library cannot have
been tampered with when it acts.
The list is the running phase's: 24 to 27 calls seen, plus what the rare paths need.
`ioctl` by request, no `PROT_EXEC` in `mmap` or `mprotect`, no `socket`, no `execve`, no
`clone` except for threads.
Cost: a compiled file in the trusted base, built in the pinned image and shipped beside the
kernels; QEMU must be dynamically linked (Debian's and Ubuntu's are); and it does nothing
under emulation, which has no `KVM_RUN`.

**C. A supervisor answering seccomp notifications** (`SECCOMP_RET_USER_NOTIF`): the parent
decides each call and can change its mind when the guest starts. No code in QEMU. But a
stateless filter cannot stop notifying, so every `KVM_RUN` return, 400 to 600 a run, would
round-trip through the launcher for the rest of the run. Rejected on cost and on putting the
Python launcher in every exit's path.

**D. A QEMU of our own**, patched to install the filter. Rejected: the product runs the
host's packaged QEMU, and a fork to maintain is a larger trusted change than B.

**E. A and B together**: A as a floor everywhere, B on top under KVM. A's gain over today is
real but lands before any hostile code runs, where it protects least. Not now; it can be
added later without touching B.

## Spike (B)

`wbshim.so` built in the unikernel image, preloaded into Debian's QEMU 10.0.13 in the
sandbox, through `wbjail`'s Landlock rules (the library and the filter file allowed
read-only). No KVM here, so the trigger was the first console write instead.

- The filter installs from the vCPU thread over all of QEMU's threads, on top of `wbjail`'s
  filter and QEMU's own (three filters deep).
- Under a list of exactly the 29 calls the Pi showed while the guest ran (cold and pooled
  together), everything else refused: a normal exit, a trap, `--timeout` and `--cpu-ms` on a
  spinning module all ended with their usual status, and no call was refused.

Not shown by the spike: anything under KVM, the pool, `ioctl` by request, `PROT_EXEC`
refused, the cost.

## Decision

Option B.

1. **Trigger:** the first `ioctl` whose request is `KVM_RUN`, from any thread. Pooled slots
   start their guest long before a module arrives; the filter is on from then.
2. **Emulation is not filtered this way.** It has no trigger and needs executable mappings
   all the time. It is the tests' accelerator, not the product's; it keeps the two
   denylists, and the results say which filter a run had.
3. **What the list holds:** the calls of the running phase from the Pi's measurement and
   from a corpus of rare paths taken first (QEMU's errors, a full output disk, each limit's
   kill, the pool's handoff and reset, a slot that exits by itself). By argument: `ioctl`
   only the requests seen; `mmap` and `mprotect` without `PROT_EXEC`; `clone` only with
   thread flags; `tgkill` only on QEMU itself; `fcntl` and `madvise` by command.
4. **Anything else kills QEMU** (`SECCOMP_RET_KILL_PROCESS`), and the run ends with a status
   that says so. A refusal with an error number would let an escaped QEMU probe the list.
5. **A failure to install is fatal.** If the library is missing, the filter is unreadable or
   `seccomp` fails, QEMU exits before the guest runs; under KVM on Linux no run goes
   unfiltered. The launcher checks that the filter is on (`Seccomp_filters` in
   `/proc/<pid>/status`) where it already polls QEMU.
6. **Staged:** first behind a flag, off by default, with every suite on the Pi run both
   ways; then on by default, the flag kept to turn it off for diagnosis only.
7. **The library** is built by `unikernel/build.sh` in the pinned image, recorded by
   checksum with the kernels, and fuzzing is not needed: it parses nothing but a filter the
   launcher wrote.

## Consequences

- The policy row for WasmBox in the attack-surface table becomes an allowlist of about 30
  calls from the first guest instruction, against 59 to 66 for the baselines' whole life.
  Before that instruction it stays two denylists.
- G2's residue shrinks: no new socket, so no datagram to another process's socket; signals
  only to itself, on every kernel.
- A QEMU update can need a list update: a new call on a common path kills every run. The
  suites on the Pi catch it; the pinned QEMU version of the Pi is recorded with the list.
- One more compiled artifact to pin, build and ship.
- macOS hosts are unchanged (no seccomp there).

## What the Pi's traces say the list is (2026-12-23)

Three runs of `bench/m3_surface.py` on the Pi under KVM, the last two with the rare paths,
the last with arguments (`bench/README.md`, "Attack surface").

- **34 calls** in the union with the guest running, against 48 to 58 over QEMU's life. Each
  run showed a call the others had not (`clock_nanosleep` and `madvise` come and go;
  `clone`, `rseq`, `set_robust_list` appear when QEMU starts a worker thread mid-run;
  `pwritev` with large output; `munmap` once). So the list is this union plus what the same
  code paths imply and no trace happened to show: a thread's exit and its stack's release
  are in; `restart_syscall`, `sigaltstack`, `gettid`, `nanosleep`, `sched_yield`,
  `getrandom`, `brk`, `lseek`, `fstat` (and `newfstatat` on a descriptor, an older glibc's
  `fstat`), `pwritev2`, `preadv2`, `fsync`, `clock_gettime` (QEMU's block layer and glibc
  under other timings and versions) are added too. 49 calls named: 47 allowed, and two
  answered with an error number (`clone3`, `unlinkat`).
- **`ioctl`: 11 requests** of the 27 of QEMU's life: seven KVM requests on the vCPU and the
  VM, the two vCPU-events requests, and `TCGETS` and `TCSETS` on the console. Added by
  reasoning, for hosts unlike the Pi: the four terminal requests glibc 2.42 uses instead,
  and `KVM_SET_DEVICE_ATTR`, with which QEMU saves a GICv3's tables when the VM stops.
  Nothing else passes.
- **No executable mapping, and no file mapping.** `mmap` and `mprotect` only with
  `PROT_NONE` or `PROT_READ|PROT_WRITE`; `mmap` only private and anonymous. Both are
  enforced by argument.
- **`clone`** only with the one set of thread flags seen; `clone3` answers `ENOSYS` as
  today, so glibc falls back. **`tgkill`** only on QEMU itself. **`madvise`** only
  `MADV_DONTNEED` (and `MADV_FREE`). **`fcntl`** only `F_SETFL`, `F_GETFL`, `F_OFD_SETLK`,
  `F_OFD_GETLK`.
- **`openat`** was seen only on the run's own output disk, read-only. Paths are Landlock's
  to check, as today; the filter adds that nothing is opened for writing or created.
- Not in the list, among what QEMU does while starting: `execve`, `socket`, `bind`,
  `listen`, `accept4`, `prctl`, `seccomp`, `memfd_create`, `io_uring_setup`, `signalfd4`,
  `epoll_create1`, `prlimit64`, `rt_sigaction`.

## Implementation (first stage, behind the flag)

`unikernel/host/wbshim.c` is the library; `unikernel/build.sh` builds it to
`out/shim/wbshim.so` with its checksum. `wbjail.run_program` writes the list (181 BPF
instructions) and `wbjail.Jail(shim=...)` hands it to QEMU in the environment, in hex: no
extra file, no extra descriptor. `wasmbox run` and `wasmbox pool` take `--qemu-filter on|off`
(off by default in this first stage; on by default since, see the staging notes) and report `qemu_filter` in every
result. When the guest first prints, the launcher or the pool reads QEMU's filter count from
`/proc`; fewer than three above its own is a `host-error` and the run is killed. That check
is the guard of decision 5, not the library: the loader only warns about a preload it cannot
load, and a QEMU that is a wrapper script would shed it. A QEMU killed by the list
(SIGSYS) is a `host-error` that says so, and `qemu_filter_kill` is set in the result.

Under emulation in the sandbox: the list's decisions checked with a BPF interpreter; a run
forced through the library without KVM is refused as unfiltered, as it should be. Under KVM:
not yet run.

## Open

- The cost per run on the Pi (the filter runs on every call; `ioctl` is tested first).
  Measured 2026-12-24 on one commit: about 14 ms on a cold run (3%), about 7 ms on a
  pooled one, no memory (`bench/README.md`, M3.5).
- The calls added by reasoning are a judgment. The staged rollout is their test: a call
  outside the list kills the run, visibly, on the Pi's suites before the flag's default
  changes.

## Staging notes (2026-12-23)

- **A kill is a `host-error` whatever the module said.** The first stage kept the module's
  status when QEMU was killed after the guest's status record and only set
  `qemu_filter_kill`; no suite but `test_filter.py` reads that field, so a call the list
  misses late in a run would have passed unseen. Decision 4 as written: the run's status
  says so.
- **The Pi's `kvm` job ran every suite both ways** (decision 6) through a matrix on
  `WASMBOX_QEMU_FILTER`: both legs green on main at `b7a7038` (among the suites:
  `test_run` 87, `test_grants` 166, `test_traps` 188, `test_filter` 126), with no QEMU
  killed by the list. **The list is now on by default** where it applies, the matrix is
  gone, and `--qemu-filter off` or `WASMBOX_QEMU_FILTER=off` remain for diagnosis. Not yet
  run under the list: what only manual and weekly runs include, the host-call corpus and
  the `bench` and `aot` jobs (their launches through `wasmbox` are filtered from now on;
  the benches don't record that yet).
- **A guest can make QEMU leave the list, and so end its own run.** Read from QEMU's
  source, not tried: a write to the flash region turns the device to I/O mode, which is
  `KVM_SET_USER_MEMORY_REGION`, outside the list. Without the list the write is absorbed;
  with it QEMU is killed and the run is a `host-error`. The guest loses only its own run,
  which it could always end. **Tested, and the reading holds (#227, 2026-12-24, the Pi
  under KVM, main at `60c54ce`):** a probe kernel that writes there
  (`tests/security/qemu/flashprobe.c`) reaches the flash without the list; with it QEMU
  is killed at the write, the run is a `host-error` with the list's message, and the next
  run is normal (`test_filter.py`, 133/133). The request stays out of the list: allowing
  it would let a guest make QEMU remap memory regions, to spare a guest a run it ended
  itself. Which call killed QEMU is not shown by the test, only that one outside the list
  did.
