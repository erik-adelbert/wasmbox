# ADR 0015: the pool, now that Firecracker starts cold faster

- Status: accepted (Erika, 2026-12-25: "adr 15: A")
- Date: 2026-12-25
- Deciders: Erika
- Issue: #241 (milestone M3.6)
- Evidence: the Pi's manual run 51733577644 on main `d17c04c`
  (`bench/results/m2-coldstart-20261225T074428Z-d17c04c5195f.json`,
  `m2-cpu-20261225T074220Z-d17c04c5195f.json`, `m3-limits-20261225T080159Z-d17c04c5195f.json`);
  `bench/README.md`, "M3.6: Firecracker beside QEMU".

## Context

ADR 0006 built the pool because QEMU is slow to start: a paused, pre-built QEMU waits, and a
run only writes its input and continues it. ADR 0013 (decision 7) left open what becomes of
it under Firecracker, to be decided with numbers. Here they are, from one run on the Pi,
`wasmbox run hello.wasm` end to end, medians of 15:

| | Whole run | Monitor's part | Monitor's peak RSS | Standing cost |
|---|---|---|---|---|
| QEMU, cold | 462 ms | 282 ms | 68.9 MiB | none |
| QEMU, pooled | 277 ms | 97 ms | as cold | a daemon; 27 MiB per waiting slot; 267 ms to refill one |
| Firecracker, cold | 262 ms | 82 ms | 11.2 MiB | none |

- A cold Firecracker run is faster than a pooled QEMU run, by 15 ms, with nothing running
  beforehand.
- CPU-bound work costs the same under both (+0.2%), and every limit holds under Firecracker,
  a little tighter than under QEMU.
- Of Firecracker's 262 ms, 169 are the CLI (Python's start and imports) and 82 the monitor
  and guest. A Firecracker pool could only shorten the 82.

Today (ADR 0013) a run that names a pool uses QEMU, even where Firecracker is there: with
`--monitor auto`, `--pool` picks the slower monitor with the larger surface.

## Options

**A. Cold Firecracker where it runs; the pool stays for QEMU only (recommended).**
- No Firecracker pool is built.
- With `--monitor auto` on a host where Firecracker runs, a run that names a pool runs cold
  under Firecracker, and the result says the pool wasn't used and why. `--monitor qemu
  --pool` still uses the pool.
- The pool's code and suites stay as they are, for hosts where Firecracker doesn't run
  (no KVM, macOS).
- Cost: a small change in the launcher and its tests. Nothing is deleted.

**B. Keep things as they are.** `--pool` keeps forcing QEMU. No work; but a user who starts
a pool on a KVM host gets runs that are slower, use six times the memory, and go through
QEMU's larger surface.

**C. Rebuild the pool on Firecracker.** Pause a booted microVM, swap its input drive,
resume.
- The most it can save is part of 82 ms out of 262; the Python CLI's 169 ms stay.
- It needs Firecracker's API socket, which a run doesn't have today (the launch is one
  configuration file, and `test_wasi.py` checks there is no more), a wider filter for the
  API thread, a daemon, and memory per waiting slot.
- None of it has been tried (drive swap after boot, pause and resume on GICv2).

**D. Remove the pool altogether.** Less code to keep (the pool is the largest host module
after the launcher), but hosts without Firecracker go back to cold QEMU, 462 ms. Can be
taken later, once it is clear which hosts still need QEMU; not proposed now.

## Recommendation

**A.** The pool existed to hide QEMU's start; Firecracker removes most of that start
instead, with a smaller monitor and no standing state. The next gain in a short run is the
CLI's own 169 ms, which is larger than everything a Firecracker pool could save and costs
nothing in surface.

## Not decided here

ADR 0013 keeps Firecracker opt-in "until #240's suites pass on the Pi". They now do, the
host-call corpus included (841/841). Whether the default becomes `--monitor auto` is its own
decision and its own PR (ADR 0013, decision 1).

## Limits of the evidence

One host (a Pi 4, GICv2), one module (hello), 15 rounds, one run. The pooled QEMU guest has
256 MiB of RAM and the cold ones 161 MiB, as the product sets them. A pool whose runs arrive
faster than slots refill falls back to cold runs; that case is not in the bench.
