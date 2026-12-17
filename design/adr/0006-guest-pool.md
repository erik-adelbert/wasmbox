# ADR 0006: Cold start below QEMU's: a pool of pre-booted, single-use guests

- Status: proposed
- Date: 2026-12-17
- Deciders: Erika
- Evidence: the cold-start bench (#43), `bench/results/m2-coldstart-*.json`, measured under KVM
  on the Pi 4; ADR 0004's constraints; Unikraft 0.21 and QEMU 8.2 sources (cited below).
  Items marked **not probed** are probed in the implementation, under its tests.

## Context

M2 asks for "instance pooling or snapshotting, so cold start goes below the M1 number" (#44):
277 ms to hello at M1.

**#43 already beat the bar.** It removed the PCI scan and the boot banner. A product run of
`hello.wasm` now reaches its first output at 213 ms and its result at 236 ms. M1's own command
reaches hello at 273 ms (Pi run on main, 6177e81). So this ADR is not needed to pass M2's bar. It
decides whether the remaining time is worth removing, and how.

**The remaining time is mostly QEMU, not the guest.** Phases of the 236 ms, from
`bench/README.md`:

| Phase | ms |
|---|---|
| QEMU before the VM exists | 153 |
| QEMU's last setup, then the guest's early boot | 43 |
| The guest from time init to `main` | 21 |
| The module and its status record | 20 |

QEMU alone takes 182 ms to ready, with no guest code. The guest's own boot is a few tens of ms,
and the module 20. A lighter guest can't touch most of this; only not starting QEMU per run can.

**The constraints are ADR 0004's (#44 section) and #44's isolation rule.** No state may cross
from one run to the next: a fresh guest, or a restored snapshot, per run; never a guest that ran
a module.

## Options

### A. A pool of pre-booted guests, each used once

The host keeps N guests booted and waiting. A run takes one, gives it its input, and lets it run
to exit as today. The host then boots a replacement.

- **Latency:** the run pays the guest's wait-to-result path only: reading the input, the module,
  the status record. On today's numbers that is about 20 ms for hello, plus the trigger's
  latency and QEMU's exit (24 ms). **Not measured;** the implementation measures it on the Pi.
- **Isolation:** each guest is booted fresh and runs one module, so no run sees another's
  memory, files or CPU state. Its CSPRNG has its own seed: Unikraft seeds from the device tree's
  `/chosen/rng-seed` (`lib/ukrandom/random.c`, `CONFIG_LIBUKRANDOM_DTB_SEED=y`), which QEMU's virt
  board fills with fresh host randomness at each boot. Checked on QEMU 10.0 (the build image): two `dumpdtb`
  runs both carry `rng-seed`, and differ in 41 bytes. The Pi's QEMU 8.2 is **not checked yet**;
  the implementation's test that two runs' `random_get` outputs differ covers it.
- **Cost:** every idle guest holds its memory. M1 measured QEMU's RSS at about 81 MB for a
  256 MiB guest. Idle CPU depends on how the guest waits (below).

### B. Snapshot and restore

Boot one guest to its waiting point and save it by migration to a file. ADR 0004 rules out
`savevm` on raw disks. Each run starts QEMU with `-incoming` from that file.

- **Latency:** QEMU still starts for every run. The bench puts that at 153 ms before the VM
  exists, and the restore adds loading the guest's RAM (not measured). At best this saves the
  guest's boot, about 64 ms of 236. That is below #43's own gains, and a long way from A.
- **Isolation, and worse:** every restored guest is the same guest.
  - **Same CSPRNG state:** without a reseed after the restore, `random_get` returns the same
    bytes in every run.
  - **Same layout:** heap and stack placement match in every run.
  - A reseed needs a fresh entropy source after the restore. That means a new device
    (virtio-rng) or the host passing a seed on the input disk. The first is more host surface;
    the second makes the host the only source.
- **Disks:** the snapshot records the disks' state, so the restored guest must find its own
  run's disk files at the same paths and sizes. That is workable, but one more coupling.

### C. Both: a pool of restored guests

This has A's latency and B's isolation problems. Restoring is only cheaper than booting if boot
is slow, and here it isn't (a few tens of ms).

## Decision (proposed)

**A: a pool of pre-booted, single-use guests**, on the host-QEMU path (KVM), behind
`wasmbox run` and an opt-in pool process. The cold path stays as it is, and stays the
reference. Snapshots are not used.

### How a pooled run works

1. **Pool start.** The pool boots each guest with:
   - its own pair of disk files, `in.img` and `out.img`. Their sizes are fixed when QEMU starts
     (ADR 0004), and set the largest input and output a pooled run can take;
   - a guest RAM size, which sets the largest `--memory`, module and tree the guest can take;
   - the kernel variant (product or fuel) as a pool parameter.

   `in.img` starts all zeros, so it has no valid header. `out.img` starts all zeros too.

2. **The guest waits.** It boots to `main`, prints a ready line on the console, and polls its
   input disk's header sector until it holds a valid header. Today's guest refuses a disk with
   no magic; a pooled guest waits instead (a kernel command-line flag, `-P`).

3. **A run.** The host:
   - takes a ready guest;
   - writes the run's regions into that guest's `in.img` in place (same inode);
   - writes the header sector last, in a single 512-byte write.

   The guest sees the magic, validates the whole header as today, and runs. Only then does the
   rest proceed as today: the status record, the guest's power-off, QEMU's exit, and the host
   reading `out.img`. The host still reads the output only after QEMU has exited (ADR 0004).

4. **Afterwards.** The guest is gone, and the pool boots a replacement in the background. A
   guest is never given a second input: the pool removes it from the ready list before it
   writes the header.

This keeps ADR 0004's disk rules and makes them simpler. Each disk is written once by the host,
after QEMU opened it, and never rewritten. So the "rewrite in place, zero the output first"
concern reduces to "write once, header last". `out.img` is never touched by the host before the
run.

### What moves off the command line

Today the kernel command line carries the run's tag, `-m` (memory), `-o` (output cap), `-T`
(tree cap) and `-f` (fuel). A pooled guest boots before the run is known, so these move into the
input header:
- version 2 of the header uses the 40 reserved bytes;
- the guest refuses values above what its boot parameters allow (RAM and disk sizes);
- the command line keeps only the fstab, `-P`, and the pool's limits.

The run's tag stays host-generated per run, so `Console`'s check that the guest reached the run
keeps working. The ready line uses a boot tag.

### Limits

- **`--timeout`** counts from the header write, not from the spawn.
- **`--cpu-ms`** is QEMU's CPU time, which now includes the guest's boot and its wait. The host:
  - records QEMU's CPU time at the header write and counts from there;
  - moves the RLIMIT_CPU backstop with `prlimit` on QEMU's pid, which Linux allows for a process
    the caller owns.

  **Not probed.**
- **A run that needs more** RAM, disk or a different kernel than any pool offers takes the cold
  path, and the JSON result says which path it took.

### Waiting, and idle cost (not probed)

The guest polls its header sector with a sleep between reads, for example 1 ms. Unikraft's
cooperative scheduler idles in WFI, so a sleeping guest exits to KVM and costs little host CPU;
the implementation measures it. If idle CPU is too high, the pool pauses waiting guests (QMP
`stop`) and resumes them (`cont`) just before the header write. The guest's next poll then comes
at once.

### Coherence (not probed)

The guest reads the header through virtio-blk, so QEMU reads the raw file. With QEMU's default
cache mode both go through the host page cache, so a read after the host's `pwrite` returns has
to see the new bytes. Unikraft adds no block cache in our path: `uk_runio` reads straight from
the device. Probes:
- the guest sees the header after a `pwrite`;
- a 512-byte header write is never read torn. The guest checks it in full anyway (magic,
  version, sizes, and a run nonce echoed in the status record).

## Consequences

- **A long-running host process.** The pool holds QEMU processes and their disk files, in a 0700
  directory per guest, as `wasmbox run` does today. Its only input is the run requests the CLI
  already takes, so it adds no new parser of untrusted data. The guests are the same, and so is
  the output parser.
- **Memory is committed for idle guests.** A pool of N costs N × QEMU's RSS while idle. The pool
  size is a host setting; zero means the cold path only.
- **Pooled limits are pool-wide.** The largest input, output, memory and tree a pooled run can
  take are fixed at pool start. Larger runs take the cold path.
- **Format change:** input header version 2 (run parameters), and the status record echoes the
  run nonce. Both get unit tests and guest tests, and `tests/security/runio` gains a pooled
  variant: a header written twice, a header naming limits above the boot's, and a torn header.
- **The isolation test #44 asks for:** a module writes memory and a file under a `:rw` grant,
  and the next pooled run (another guest) can't see either. Also, two pooled runs' `random_get`
  outputs differ.
- **Measured on the Pi:**
  - request to first output, and to the result, pooled against cold, interleaved, M1's harness;
  - idle CPU and RSS per pooled guest.

## Not chosen, and why

- **Snapshots (B, C):** they keep QEMU's start in every run, which is most of the time. They
  also clone the CSPRNG state and memory layout into every run.
- **Reusing a guest after its run, reset in place:** ruled out by #44's isolation rule.

## Revisit when

- QEMU's start stops dominating, for example with a lighter VMM (#45 looks at Firecracker).
- Snapshots gain a trusted post-restore reseed, and restore costs less than QEMU's start.
- The pool's idle cost turns out higher than its latency gain is worth, on the Pi's numbers.
