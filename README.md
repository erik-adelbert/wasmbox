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
  limits, a guest pool) is done; its [review](design/milestones/m2-review.md) waits for sign-off.
- **In progress:** "AOT: compiled execution" ([ADR 0009](design/adr/0009-aot-product-path.md)).
- **Next:** M3.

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
