# WasmBox

We are building a wasm sandboxer.

The question behind it:
Can we build a smaller, faster and more resource-efficient isolated execution environment by combining a library OS with a lightweight WebAssembly runtime, without compromising the isolation guarantees?

The goal:
the secure sandbox for arbitrary third-party code, with AI-agent execution as the primary use case.

Tne non-goal:
Not a generic serverless platform.

The environment:
1 MacbookAir M4/10/24GB + ethernet
1 Raspi 8GB + ethernet
colima + kind

Me:
a seasonned coder with a good knowledge of coding and a broad technical spectrum (network, hardware, system)

The milestone:
0: the idea is that a model with agent could automatically quality verify the generated code and artifact to an extent without having to recompute or remember everything. Constrained dev and CI environment (lint rules, hash of critical files, basic security tests, conventional commits enforcement, no token stored, scripts, terraform and whatever needed to support dev).

1: Basic Unikraft + WAMR integration
2: Complete WASM execution platform
3: Execution platform + security evaluation
4: Confidential WASM execution with attestation
