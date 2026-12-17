# Milestones

Each milestone lists acceptance criteria that a machine or a reproducible measurement can check.
Status: `M0` is complete (signed off 2026-12-16; follow-ups in the GitHub milestone).
`M1` is complete (signed off 2026-12-17, review in `m1-review.md`). `M2` is accepted
(2026-12-17). `M3`–`M4` are **proposed drafts**: Erika accepts or edits them before work starts. Tasks live in GitHub issues under the matching GitHub milestone.

## M0: Harness (constrained dev and CI)

Goal: the agent can work autonomously, and its output is verified mechanically.

- [x] Pinned devcontainer toolchain, with every artifact checksum-verified (`.devcontainer/`)
- [x] `make check` = lint (shell, YAML, Actions, Dockerfile, Terraform, C format) + gitleaks + lock + commitlint + harness self-tests
- [x] Git hooks: commit-msg, pre-commit, pre-push
- [x] Claude Code hooks: protected-edit prompt, bypass-command deny, lint on edit, `make check` on stop
- [x] `harness.lock` tripwire and the signed-commit `gate` (ADR 0001), with end-to-end tests
- [x] CI workflow: `check`, `gate`, `kvm-smoke`
- [x] Terraform for repository settings and the `main` ruleset
- [x] Erika: bootstrap reviewed and signed, ruleset applied, least-privilege token swapped in
- [x] Pi runner online and `kvm-smoke` green
- [x] First agent PR auto-merged through the full pipeline

## M1: Unikraft + WAMR "hello" (done 2026-12-17)

Goal: a Unikraft unikernel embedding WAMR runs a WASI `hello.wasm` under QEMU/KVM on arm64.

- `make m1-build` produces a unikernel image from pinned Unikraft + WAMR revisions.
- `make m1-run` boots it under QEMU (TCG in the sandbox, KVM on the Pi) and prints `hello from wasm`.
- CI on the Pi records image size, boot-to-first-output time and peak RSS to `bench/results/`
  (one `m1-<date>-<commit>.json` per run, as accepted in the M1 review).
- Baseline captured for comparison: the same module under `wasmtime` and under WAMR `iwasm` on Linux.
- ADR: WAMR execution mode (interpreter, fast-JIT or AOT) for M1, with justification.

## M2: Complete WASM execution platform (accepted 2026-12-17)

Goal: a usable sandbox runner for agent-generated code.

- Host CLI/API: submit module + args + stdin + resource limits → get stdout/stderr/exit code.
- WASI preview1 subset with explicit capability grants (preopened dirs, no network by default).
- Limits enforced and tested: memory, fuel or CPU time, wall clock, output size.
- Instance pooling or snapshotting, so cold start goes below the M1 number.
- Benchmarks against baselines (wasmtime in a container, gVisor, Firecracker if feasible): cold start, throughput, RSS, image size.

## M3: Security evaluation (proposed)

Goal: evidence for "without compromising isolation".

- Threat model document (attacker = the submitted module, plus a malicious host-call sequence).
- `tests/security/` escape corpus: path traversal, out-of-bounds memory, resource exhaustion, host-call abuse, timing of limits.
- Continuous fuzzing of the host interface (WASI shims, loader) with crash triage.
- Comparison table of attack surface (syscalls or hypercalls reachable) against the baselines.

## M4: Confidential WASM execution with attestation (proposed)

Goal: run modules in a confidential VM and prove which code ran.

- ADR on the TEE target: Arm CCA (Realms) emulation vs. x86 SEV-SNP/TDX hardware. The Pi 4 and the M4 have no CCA hardware, so this likely means FVP/QEMU emulation, or cloud hardware.
- Measured boot of the unikernel and the module hash in the attestation evidence.
- Verifier that checks the evidence before releasing secrets or inputs.
