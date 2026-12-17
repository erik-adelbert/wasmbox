# ADR 0006: Cold start below QEMU's: a pool of paused, unbooted QEMUs

- Status: accepted (Erika, 2026-12-17)
- Date: 2026-12-17
- Deciders: Erika
- Evidence: the cold-start bench (#43): `bench/results/m2-coldstart-20261217T215034Z-b77156cff834.json`
  and `bench/README.md`, measured under KVM on the Pi 4 with QEMU 8.2.2. Also ADR 0004's #44
  constraints, and Unikraft 0.21 and QEMU sources (cited below). Items marked **not probed** are
  probed in the implementation, under its tests.
- Amends: ADR 0004's #44 notes (listed under Consequences).

## Context

M2 asks for "instance pooling or snapshotting, so cold start goes below the M1 number" (#44):
277 ms to hello at M1.

**#43 already beat the bar.** It removed the PCI scan and the boot banner. In the committed run,
the banner-off kernel reaches `main` at 218 ms and the module's result at 238 ms. The module's
output comes between the two. M1's own command reached hello at 273 ms in CI run 50169576219 on
main; that is a CI artifact, not committed. So this ADR is not needed to pass M2's bar. It
decides whether the remaining time is worth removing, and how.

**The remaining time is mostly QEMU, not the guest.** Phases of the 238 ms (per-run medians,
`bench/README.md`):

| Phase | ms |
|---|---|
| QEMU before the VM exists | 153 |
| QEMU's last setup, then the guest's early boot | 43 |
| The guest from time init to `main` | 21 |
| The module and its status record | 20 |

QEMU alone (`qemu-alone`: `-S`, the machine built and the kernel loaded) takes 182 ms to ready.
A lighter guest can't touch that; only not starting QEMU per run can.

**Isolation (#44):** no state may cross from one run to the next. Each run gets a fresh guest or
a restored snapshot, never a guest that ran a module.

## Options

All latencies below are estimates from the bench's phases. **None is measured;** the
implementation measures the chosen one on the Pi.

### D. A pool of paused QEMUs, not yet booted

The pool spawns QEMU with `-S`: the machine is built, the kernel and initrd are in guest RAM,
and no vCPU has run. A run writes its whole input disk, then sends QMP `cont`. The guest boots
as today and runs its module.

- **Latency:** the run pays the guest's boot and the module. That is the bench's 238 ms minus
  QEMU's 182 ms to ready: about 56 ms.
- **The guest runs no code before its input is complete.**
  - There is nothing to poll, no idle CPU, and no handshake the guest could forge.
  - No header can be read half-written: the host finishes writing before `cont`.
  - The boot path stays today's, with its validation.
- **Isolation:** each QEMU is built per run and runs one guest. Its CSPRNG has its own seed:
  - Unikraft seeds from the device tree's `/chosen/rng-seed` (`lib/ukrandom/swrand.c`,
    `CONFIG_LIBUKRANDOM_DTB_SEED=y`);
  - QEMU's virt board fills that from host randomness when it builds the machine;
  - checked on QEMU 10.0 (the build image): two `dumpdtb` runs differ in 41 bytes, `rng-seed`
    included. The Pi's 8.2 is **not checked yet**, and a test covers it (below).
- **Cost:** a paused QEMU holds its RSS: the kernel image, the DTB and QEMU itself. Guest RAM
  isn't touched yet. **Not measured.** It uses no CPU.

### A. A pool of booted guests waiting for input

The guest boots to `main` and polls its input disk until the host writes a header.

- **Latency:** the module and the trigger: about 20 ms plus the polling interval. That is 35 ms
  or so better than D.
- **Costs that D doesn't have:**
  - **Idle CPU:** each poll is a polled virtio request, so an MMIO exit and a host `pread`. At
    1 ms that is 1000 a second per guest. The sleeps between polls idle in WFI
    (`schedcoop.c`, `generic_timer.c`); the polls themselves don't.
  - **A torn header:** Linux doesn't make a buffered `pwrite` atomic against a concurrent
    `pread`, so the guest can see half of the host's write. It needs a checksum, and the rule
    "poll until complete, validate once".
  - **A forgeable handshake:** the booted guest's console is a channel the pool must not trust
    after the header.
  - **A clock signal:** a waiting guest's monotonic clock tells its module how long the slot
    waited.

### B. Snapshot and restore

Boot one guest to its waiting point and save it by migration to a file. ADR 0004 rules out
`savevm` on raw disks. Each run starts QEMU with `-incoming` from that file.

- **Latency:** QEMU still starts for every run, 153 ms before the VM exists. The restore adds
  loading the guest's RAM. Cheaper restores exist (file-backed RAM with `x-ignore-shared`,
  QEMU 9's mapped-ram), but none skips QEMU's start. At best B saves the guest's boot, a few
  tens of ms, which is less than D.
- **Every restored guest is the same guest:**
  - its CSPRNG state, and everything derived from it before the snapshot, is cloned into every
    run;
  - Unikraft reads `rng-seed` once and never reseeds with `DTB_SEED`: `LIBUKRANDOM_RESEED`
    depends on `!DTB_SEED`;
  - a fresh seed after the restore needs new guest code, and it doesn't undo what was derived
    before.

### C. A pool of restored guests

This has A's latency and B's cloning. Restoring is only cheaper than booting when boot is slow,
and here it isn't.

## Decision (proposed)

**D: a pool of paused, unbooted QEMUs, each used once**, on the host-QEMU path (KVM), opt-in.
The cold path stays as it is, and stays the reference. Snapshots are not used. A is a later
step, taken only if the Pi shows D's ~35 ms extra matters, with its costs above handled.

### Processes, and who does what

- **The pool process** spawns, pauses and reaps QEMU processes and owns their consoles. It
  handles nothing untrusted beyond QEMU's console bytes: it never parses an output disk, never
  touches a host path from a request, and never copies anything back.
- **`wasmbox run`** does all of that as today, as the calling user:
  - packs the input and writes it into the slot's `in.img`;
  - parses `out.img`;
  - copies back `:rw` grants.
- **The pool's socket** is in a 0700 directory, mode 0600, and checks the caller's uid
  (`SO_PEERCRED`). The pool hands the client the slot's disk files as descriptors
  (`SCM_RIGHTS`), never as paths.

### A slot's life

A slot is one QEMU, its own 0700 directory and its own disk files. Its states go one way only:
spawned → paused → taken → dead. Nothing ever puts a slot back into "paused".

1. **Spawned.** QEMU starts with `-S` and `-qmp` on a pipe the pool owns. The slot's settings
   are fixed now and set the most a run in it can take:
   - disk sizes;
   - guest RAM;
   - the kernel variant (product, or fuel for `--fuel`).

   `in.img` and `out.img` are created zeroed (sparse) at their full size. The host never
   truncates or extends them afterwards: QEMU's image locks are advisory and don't stop a
   `pwrite`, but a size change would break the device's view.
2. **Paused.** QMP has answered `qmp_capabilities`, so the machine is built. A paused slot older
   than a maximum age is killed and replaced.
3. **Taken.** The pool removes the slot from the paused list before it does anything else, then
   hands its disk descriptors to one client.
   - The client writes the input, regions and header, and closes the descriptor.
   - The pool records QEMU's CPU time and the time, then sends `cont`.
   - The run's console starts there. The pool reads it with a bounded tail, as `Console` does
     today. One flooding guest can't stall the loop that enforces the other slots' limits.
4. **Dead.** The guest powers off and QEMU exits. The pool gets its status and rusage from
   `wait4` on that pid, and the client reads `out.img` and copies back. Then the slot's
   directory is deleted. Its path is never reused, and a replacement is spawned.

### What moves off the command line

`-append` is fixed when QEMU spawns, so the run's parameters move into the input header:
- the tag;
- `-m` (memory);
- `-o` (output cap);
- `-T` (tree cap);
- `-f` (fuel).

They go in a version 2 header, in a parameter block after the region table, between bytes 256
and 511, which are zero today. The guest refuses a value above what its boot allows. The
command line keeps the fstab and the slot's limits.

No checksum or nonce is needed: the guest boots only after the client has finished writing.
The output format is unchanged.

### Limits and accounting

- **`--timeout`** counts from `cont`.
- **`--cpu-ms`** counts QEMU's CPU time from `cont`. QEMU's boot-to-pause CPU is recorded at
  `cont` and subtracted. The RLIMIT_CPU backstop moves with `prlimit` on QEMU's pid:
  - Linux allows that when the real, effective and saved uids match;
  - only lowering is unprivileged, so QEMU spawns with an unlimited hard limit, and the pool
    lowers both limits at `cont`.

  **Not probed.**
- **Rusage is per pid** (`wait4`), never `RUSAGE_CHILDREN`. In a long-lived process that sums
  every guest ever reaped, so `qemu_cpu_ms` would always reach the backstop, and an OOM kill
  would read as `cpu-limit`.
- **The JSON result** gains:
  - the path (`pooled` or `cold`);
  - the kernel's sha256;
  - the slot's age when taken;
  - QEMU's CPU time at `cont`.

  `seconds` is measured from `cont`.
- **A run that needs more** than any slot offers (disk, RAM, kernel), or that finds no paused
  slot, takes the cold path. It doesn't wait.

### The pool's own limits

- **Size:** a host setting, per kernel variant and size class. Zero means cold only. Under a
  burst the pool falls back to cold runs while replacements take about 182 ms to spawn.
- **Resources:** a cgroup per slot, with `memory.max` and a CPU weight, so a running guest
  can't get paused slots or the pool OOM-killed or starved. The pool sets its own
  `oom_score_adj` low.
- **Start and stop:**
  - on start, the pool kills QEMUs left by an earlier pool, found by its cgroup, and deletes
    its root directory's slots. Those hold earlier inputs and outputs;
  - QEMUs get `PR_SET_PDEATHSIG`, so a dead pool takes them down;
  - a client that disconnects before its run ends gets its slot killed.
- **Upgrades:** the pool records each kernel's sha256 when it spawns a slot. If the file
  changes, paused slots are killed and respawned.

### Threat model

- **A guest that escapes into QEMU** can reach anything QEMU's uid can. Pooling makes that
  worse than the cold path: paused slots are future runs, and an escaped QEMU running as the same
  uid can write into their disks or ptrace them.
  - Each slot runs QEMU with `-sandbox on` (seccomp), as the cold path should too.
  - A uid per slot is the stronger fix. It is listed for M3, not built here.
- **What a module sees of the pool:** its guest booted after `cont`, so the monotonic clock
  starts after the run's input was written.
  - Whether the virtual counter advanced while QEMU was paused is **not probed**. QEMU adjusts
    the arm virtual counter across `stop`/`cont` by default (`kvm-no-adjvtime` off).
  - The wall clock is the host's (PL031), as on the cold path.
- **The pool's inputs:**
  - run requests from local clients of the caller's uid;
  - QEMU's QMP replies and console, from processes it spawned and limits.

  It parses no disk.

## Consequences

**Format:** input header version 2. Its parameter block gets unit tests and guest tests, and
`tests/security/runio` gains:
- parameters above the slot's limits;
- a version 1 header in a pooled slot;
- a version 2 header on the cold path.

**Tests for #44's acceptance:**
- **Isolation:** a module writes memory and a file under a `:rw` grant, and the next pooled run
  (another slot) can't see either.
- **CSPRNG:** two pooled runs' `random_get` outputs differ, on the Pi's QEMU 8.2.
- **Slot states:** a slot is never handed out twice, and a client never gets another slot's
  descriptors.
- **Accounting:** a pool that has reaped many guests still reports one run's CPU time and RSS.

**Measured on the Pi:**
- request to first output and to the result, pooled against cold, interleaved, M1's harness;
- paused RSS per slot;
- spawn-to-paused time, which is the refill rate.

**ADR 0004 amended:**
- **The trigger:** QMP `cont` on a paused machine replaces the serial trigger ADR 0004 left open.
  The PL011 polling it would need is no longer required.
- **"Rewrite in place, zero the output first":** each slot's disks are written once by the
  host, before the guest runs, and never rewritten. `out.img` is created zeroed with the slot.
- **"`cache=none` first":** the default cache is kept. The host's writes all complete before
  `cont`, so no read can race them.

## Not chosen, and why

- **A (booted guests waiting):** about 35 ms faster than D, but it costs idle CPU, a torn-header
  protocol, a handshake to distrust, and a clock signal. It is a later step if measured worth it.
- **B, C (snapshots):** they keep QEMU's start in every run, and clone the CSPRNG state into
  every run.
- **Reusing a guest after its run, reset in place:** ruled out by #44.

## Revisit when

- QEMU's start stops dominating, for example with a lighter VMM (#45 looks at Firecracker).
- D's measured latency leaves a gap that A's ~35 ms would close and that matters.
- Paused slots' RSS makes the pool too costly for the Pi's 8 GB.
