# ADR 0005: Bounding a run's CPU: fuel in the guest, CPU time from the host

- Status: accepted (#55)
- Date: 2026-12-17
- Deciders: Erika
- Evidence: `design/research/m2-cpu/` (#40) and `bench/results/m2-cpu-*.json` (CI on main).
  The metering cost was measured under KVM on the Pi 4. The functional tests ran under TCG, with no performance claims.

## Context

Until #40, the only CPU bound was the host's wall clock (`--timeout`). The issue asks for a
fuel or CPU-time limit, with distinct statuses for an infinite loop, a loop that ends just under
the limit, and a host-call loop. It also asks for the overhead to be measured on the Pi.

Three things constrain the choice:
- **WAMR 2.4.6's instruction metering** (`WAMR_BUILD_INSTRUCTION_METERING`) checks and
  decrements a counter on every fast-interp dispatch (`wasm_interp_fast.c`,
  `FETCH_OPCODE_AND_DISPATCH`). The counter is an `int`, so a limit is at most 2^31-1
  instructions. It is a compile-time switch: when it is built in, every run pays for the check,
  whether or not a limit is set.
- **Guest-side timers can't stop a loop.** `wasm_runtime_terminate` is only polled when WAMR's
  thread manager is built in (`CHECK_SUSPEND_FLAGS`). We build without it (ADR 0003), and
  Unikraft's scheduler is cooperative, so a timer thread never runs while the interpreter spins.
- **Instruction counts don't bound host time.** A loop that calls `random_get` on 64 KiB at a
  time runs a few instructions per iteration and spends almost all its time in WAMR's WASI layer
  and the guest kernel. At 2^31-1 fuel it would run for hours. Bulk memory operations are the
  same: `memory.fill` over all of linear memory is one dispatch.
- **Code can run at instantiation.** WAMR runs a start section, and an exported `_initialize`
  or `__post_instantiate`, inside instantiation, on an exec env of its own, before a limit can
  be set on the one that runs `_start`.

## Options

1. **Fuel only**, with metering in the one product kernel. This is deterministic, but it doesn't
   bound host-call loops, and every run pays the metering cost.
2. **CPU time only**, enforced from the host on QEMU's CPU time. This bounds everything,
   including host calls, device emulation and boot, and costs nothing inside the guest. It is
   not deterministic: the same module may stop at different points from run to run, and the
   limit counts boot.
3. **Both, with metering in every kernel.** This covers both cases at the cost of the metering
   overhead on every run.
4. **Both, with metering in a second kernel.** The product kernel has no metering. A `fuel`
   kernel, the same build with metering, is used only when `--fuel` is given.

## Measurements

These come from the Pi 4 under KVM (`design/research/m2-cpu/`). On `cpu_work`, a dispatch-heavy
workload, the metered kernel did the same work 7.5% slower with no limit set, and 8.6% slower
with `--fuel` set. Samples spread by about ±3%, and the overhead fell between 6% and 10% in
every pairing. Boot time is unchanged, and the image is 12 KB larger.

Two later runs of `bench/m2_cpu.py` in CI (the PR, then main after #55) measured 10.8% and
15.4% (11.1% and 15.1% with `--fuel` set). The fuel kernel's work time was steady across all
three runs (4.53 to 4.71 s); the product's moved (4.08 to 4.25 s). So metering costs 8 to 15%
on this workload, and more runs would narrow it. The decision stands either way: a larger cost
only strengthens the case for keeping metering out of the product kernel.

## Decision

Option 4: both limits, with metering only in the `fuel` kernel.

- **`--cpu-ms N` is the general CPU bound.** It covers QEMU's CPU time across all threads,
  boot included, and its status is `cpu-limit`. The host polls `/proc/<pid>/stat` every 20 ms,
  and `RLIMIT_CPU` serves as the kernel's backstop (whole seconds, and the only mechanism on
  macOS). In the build-image container it uses `ulimit -t`, also in whole seconds.
- **`--fuel N` is the deterministic bound, for callers who need repeatable accounting.** It
  takes 1 to 2^31-1 fast-interp dispatches. The guest gets `-f N` and sets the instruction
  limit on its exec env. Running out of fuel is status record kind 4 (`fuel`, `io-format.md`).
  `wasmbox run --fuel` picks the fuel kernel; the product kernel refuses `-f`.
  - Fuel is not a CPU bound (host calls, bulk memory). The CLI says so, and callers pair it
    with `--cpu-ms`.
  - With `-f`, the guest refuses a module that runs code at instantiation: a start section,
    `_initialize` or `__post_instantiate`. WASI commands don't, so this costs nothing in
    practice.
  - The guest recognises running out of fuel by WAMR's exact exception text. Other exception
    texts can carry names the module chose (an unlinked import's), so a substring match would
    let a module fake the status.
- **`--timeout` stays the outer bound.**
- **Exit status:** every limit exits with 124, and the JSON status tells `timeout`,
  `cpu-limit` and `fuel` apart.

## Consequences

- **Two kernels to build, ship and test.** `build.sh fuel` builds the second one, `make m1-test`
  and CI build it too, and the Pi job receives it. Pooling (#44) needs a pool per kernel, or it
  ignores `--fuel`.
- **WAMR's semantics come with fuel.** It counts fast-interp dispatches, not wasm instructions;
  fast-interp fuses some instructions, but the count is exact and repeatable for a given module
  and input. The 2^31-1 ceiling is about 11 s of `cpu_work` on the Pi, so longer runs need
  `--cpu-ms`. Raising the ceiling would mean patching WAMR to use a 64-bit counter.
- **`--cpu-ms` counts boot** (tens of ms under KVM) and QEMU's own threads. It is a resource
  bound, not a measure of the module alone.
- **Reporting `cpu-limit` needs proof.** A status record the guest already wrote wins over a
  limit that fired during shutdown. A SIGKILL counts as `cpu-limit` only when QEMU's measured
  CPU time reached the backstop, so the OOM killer or an outside `kill -9` isn't reported as
  one. In the container, the soft limit is below the hard one, so the kill is SIGXCPU.
  `RLIMIT_CORE` is 0, so no core dump holds guest RAM.
- **The iwasm baseline (`bench/`) stays without metering**, like the product kernel, so the M1
  comparison is unchanged.

## Revisit when

- **Metering gets cheaper:** an upstream change to WAMR, a different counting point (per block,
  not per dispatch), or a JIT or AOT mode (ADR 0003). Then option 3, a single kernel, becomes
  attractive.
- **We need fuel above 2^31-1.**
- **Pooling (#44) makes two kernels expensive.**
