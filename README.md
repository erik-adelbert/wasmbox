# WasmBox

A secure sandbox for arbitrary third-party code, with AI-agent code execution as the primary
use case. It combines a library OS ([Unikraft](https://unikraft.org)) with a lightweight
WebAssembly runtime ([WAMR](https://github.com/bytecodealliance/wasm-micro-runtime)).

> Can we build a smaller, faster and more resource-efficient isolated execution environment by
> combining a library OS with a lightweight WebAssembly runtime, without compromising the
> isolation guarantees?

Status:

- **M0** (development harness) and **M1** (Unikraft + WAMR "hello") are complete.
- **M2** (a complete WASM execution platform: the `wasmbox run` CLI, WASI with explicit grants,
  limits, a guest pool) is complete ([review](design/milestones/m2-review.md)).
- **AOT** (compiled execution, [ADR 0009](design/adr/0009-aot-product-path.md): blessed CPython
  and QuickJS run from pinned `.aot` files by default, other wasm with `--aot`) is complete
  ([review](design/milestones/aot-review.md)).
- **M3** (a security evaluation) is written up as a technical report,
  [`report/wasmbox-tr.md`](report/wasmbox-tr.md), reviewed by its owner on 2026-12-26. It is
  a study on one machine, not a definitive evaluation; its section 9 lists the limits.
- **M3.5** (a smaller host surface: a system-call allowlist for QEMU,
  [ADR 0010](design/adr/0010-qemu-allowlist.md)) and **M3.6** (Firecracker as the monitor,
  [ADR 0013](design/adr/0013-firecracker-monitor.md)) are done. `wasmbox run` uses
  Firecracker where it can (arm64 Linux with KVM) and QEMU elsewhere; the result names the
  monitor used and why.
- **M4** (confidential execution with attestation) is deferred: Arm CCA isn't pursued
  beyond simulation, and the Raspberry Pi's TrustZone is no substitute.

What the report found, in short (Raspberry Pi 4 under KVM, medians):

- **Start-up:** a cold `wasmbox run` of a hello module takes 254 ms end to end under
  Firecracker, against 449 to 551 ms for the container and microVM baselines in an earlier
  run. About 160 ms of it is the Python CLI.
- **Memory:** Firecracker peaks at 11 MiB for that run, QEMU at 46 to 69 MiB.
- **Compute:** WAMR's interpreter is 22 to 25 times slower than wasmtime; compiled ahead of
  time it is about level on the loop compared, at the price of a compiler and compiled code in the trusted base.
- **Isolation:** every check in the two hostile-module corpora held; fuzzing found bugs only
  in a loader WasmBox doesn't expose to attackers (a rule the evaluation relied on and
  didn't test). No VM escape was attempted, and the baselines' attack
  surface was compared by policy only.

See [`STATE.md`](STATE.md) and [`design/milestones`](design/milestones/README.md).

## Working on it

```bash
make hooks   # once per clone: install git hooks
make check   # the full gate, run inside the pinned toolchain container (needs Docker)
```

This repository is developed mostly by an AI agent under mechanical guardrails. See
[`CLAUDE.md`](CLAUDE.md) and [ADR 0001](design/adr/0001-harness-trust-model.md).

## License

[Apache-2.0](LICENSE).
