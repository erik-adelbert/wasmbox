# ADR 0014: what holds a compromised Firecracker, and the jailer

- Status: accepted (Erika, 2026-12-25: "adr 14: A")
- Date: 2026-12-25
- Deciders: Erika
- Issue: #239 (milestone M3.6)
- Evidence: the Pi's trace (`bench/results/m3-surface-fc-20261224T211707Z-bf7c0865bcd3.json`);
  the Pi's `kvm` job on main `aa43528` (the run suite under Firecracker, 90/90, in the jail
  and under the filter); `tests/security/qemu/test_confine.py` and `test_filter.py` section
  2b; Firecracker v1.19.0's `docs/jailer.md` and `src/vmm/src/vstate/memory.rs`; Linux
  v6.8's `fs/coredump.c`. The jailer itself was read, not run: it needs root.

## Context

ADR 0013 decision 5 chose containment without root and left three things to #239: a shorter
jail, a filter of ours, and a report on the jailer. The first two are merged and tested
(#259, #260, #261). This is the report, with what is left open after them.

## What holds a compromised Firecracker today

An escaped guest holds Firecracker's process, as the user who ran `wasmbox`.

| Layer | What it gives | Tested by |
|---|---|---|
| Landlock list (#259) | Opens only itself, `/dev/kvm`, `/sys/devices/system/cpu`, the kernel, the initrd, the filter, the run's directory. Nothing of `/usr`, `/etc`, `/proc`, the home directory. | `test_confine.py`, Pi |
| Our seccomp filter (#260) | 25 calls on the main thread, 18 on the vCPU's: no socket, no `openat`, no `stat`, no `clone`, no `execve`, no `mprotect`, no executable or file mapping; `ioctl` only `KVM_RUN` and `TIOCGWINSZ`. Pinned byte for byte. | `test_filter.py` 2b, Pi |
| Pre-exec filter (`wbjail`) | Under ours from the exec on: the same denials as QEMU's tier 1. | `test_confine.py` |
| Process | Static binary, `TZ=UTC0` as its whole environment, no API socket, stdin `/dev/null`, own session, `RLIMIT_CORE` 0 (1 after this ADR), `RLIMIT_CPU` when the run has a CPU limit. | `test_wbio.py`, `test_confine.py` |

Against QEMU's residue in ADR 0012: reading `/etc`, `/sys`, `/usr` is closed; `stat` of any
path is closed (no `stat` call passes the filter); `sendmsg` and file locks are closed (no
such call).

## What is left

1. **A signal to the user's other processes, on kernels before 6.12.** The filter keeps
   Firecracker's own rule for `tkill`: any thread, `SIGABRT` (both threads) or signal 35
   (the main thread). Firecracker needs it to kick its vCPU and to abort; the thread's id
   isn't known when the filter is compiled, and the pre-exec filter names no signal call.
   So a compromised Firecracker can kill any process of the same user that handles
   neither signal. From
   Linux 6.12 the jail's Landlock scope refuses it: tried in the sandbox (kernel 7.0), the
   call answers EPERM and the target lives; unconfined it dies. The Pi runs 6.8: there it
   would pass (reasoned from the Landlock ABI, not run).
2. **Guest memory in a core, where the host pipes cores to a handler.** Firecracker does
   not mark guest memory `MADV_DONTDUMP` (QEMU has `dump-guest-core=off`). `RLIMIT_CORE` 0
   stops a core file; the kernel ignores it for a piped `core_pattern` (systemd-coredump,
   apport). The kernel skips the pipe for a limit of exactly 1 (`fs/coredump.c`, the value
   it gives its own helpers), and a limit of 1 is also below any core file's minimum.
3. **No memory or process cap on a cold run's monitor.** Cold runs have no cgroup under
   either monitor (the pool's slots do, and the pool stays on QEMU until #241). The filter
   has no `clone`, so no new process; anonymous memory is not capped.
4. **A window at boot.** The main thread installs its filter just after it resumes the
   machine. Between the two, guest code runs while the main thread is under the pre-exec
   filter alone. The vCPU's own filter is installed before its first `KVM_RUN`.
5. **`/dev/kvm` stays open**, as it must. Of `ioctl`, only `KVM_RUN` passes on the vCPU
   thread and `TIOCGWINSZ` on the main one, on any descriptor.
6. **No cap on what it writes.** `pwrite64` passes on the main thread, the output disk is
   open for writing, and nothing sets `RLIMIT_FSIZE`: a compromised Firecracker can grow
   that file until the user's disk or quota is full. The run's directory is removed after
   the run.

## What the jailer would add, and what it needs

Firecracker's `jailer` starts as root, then: clears the environment and descriptors,
copies the binary into a fresh directory, sets limits, makes a cgroup, enters a new mount
namespace and `pivot_root`s into that directory, makes `/dev/kvm` there with `mknod`,
optionally a new PID namespace and a network namespace, drops to a given uid and gid, and
execs Firecracker.

| It adds | Against the list above |
|---|---|
| A uid of its own | Closes 1 on any kernel. Also: the user's files are another user's. |
| A PID namespace, if asked (`--new-pid-ns`) | Closes 1 too. |
| A cgroup a run, if given limits (`--cgroup memory.max=...`) | Closes 3. |
| Resource limits (`--resource-limit fsize=...`) | Closes 6; so does a limit of ours, without root. |
| `pivot_root` into an empty tree | Nothing the Landlock list and the filter leave open today; a second, independent wall for paths. |
| A network namespace | Nothing: no socket call passes the filter. |

It closes neither 2, 4 nor 5, though behind a uid and an empty root the window of 4
reaches less.

What it needs: **root** for each run (`pivot_root`, `mknod`, `setuid`, cgroup writes), so a
setuid helper, a sudo rule or a root daemon in front of a tool that today needs none; a
uid for each concurrent run and a root-owned base directory; the kernel, the initrd and
the run's disks placed inside each run's tree; and a copy of the 3.8 MB binary a run. Its
cost on the cold path is not measured: measuring it takes a root session on the Pi.

## Options

- **A. Stay without root (recommended).** Keep ADR 0013 decision 5. Record 1, 3, 4 and 5 as
  residue in the threat model. Close 2 by setting `RLIMIT_CORE` to 1 instead of 0, for
  both monitors: one line in each spawn path (the CLI, the pool, the AOT compiler, the
  container's `ulimit`) and its checks in `test_confine.py` (a harness PR). Close 6 by
  setting `RLIMIT_FSIZE` for Firecracker to the output disk's size, in the same PR
  (Firecracker stops on `SIGXFSZ` with its exit code 151). Item 1 goes away on a host with Linux 6.12 or later, with no change of ours.
- **B. A. plus the jailer as an opt-in for root deployments** (`--jailer`, refused without
  root). Closes 1 and 3 there. A second start path to build, test on the Pi as root, and
  keep; it serves a deployment WasmBox does not have today.
- **C. A. plus a PID namespace without root**, through an unprivileged user namespace
  where the host allows them. Closes 1 on older kernels. Not tried: `/dev/kvm` through a
  user namespace, the id maps, the cost, and the hosts that forbid it all need work, for a
  gap a kernel upgrade closes.

**Recommendation: A.** The jailer's main gain here, a uid, was already declined for QEMU
(ADR 0012, option C) for the same reason: root in front of a user's tool. What it would
close beyond that is one signal on old kernels and a memory cap. B is the right shape if
WasmBox is ever run as a service; it can be decided then, with a measurement.

## After the decision (2026-12-25)

Option A is built. Two limits of it, found in review: where the host's hard core limit is
already 0 it can't be raised to 1, so there a piped handler still gets Firecracker's core
(QEMU has `dump-guest-core=off`); and the rule for a limit of 1 was read for a piped
`core_pattern` in Linux 6.8, not for the socket form newer kernels add.

## A correction to ADR 0013

Its decision 5 lists "the per-run cgroup, as today" among what a Firecracker run keeps.
There is none on a cold run, under either monitor: only the pool's slots have one. Item 3
above is the fact.

## Consequences (if A)

- The threat model's G2 gains the list above for Firecracker.
- `RLIMIT_CORE` 1 in `wbcli.spawn`, `wbpool`, `wbaot` and the container's command, and
  `RLIMIT_FSIZE` for Firecracker, with tests (one harness PR).
- The jailer is not measured. #239 closes with this ADR and that PR.
