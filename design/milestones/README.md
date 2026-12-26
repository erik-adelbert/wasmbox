# Milestones

Each milestone lists acceptance criteria that a machine or a reproducible measurement can check.
Status: `M0` is complete (signed off 2026-12-16; follow-ups in the GitHub milestone).
`M1` is complete (signed off 2026-12-17, review in `m1-review.md`). `M2` is complete
(signed off 2026-12-20, review in `m2-review.md`).
"AOT: compiled execution" (ADR 0009) is complete (signed off 2026-12-21, review in
`aot-review.md`). `M3`'s report was reviewed by Erika on 2026-12-26. `M4` is **deferred** (below). Tasks live in GitHub issues under the matching GitHub milestone.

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

## M2: Complete WASM execution platform (done 2026-12-20)

Goal: a usable sandbox runner for agent-generated code.

- Host CLI/API: submit module + args + stdin + resource limits → get stdout/stderr/exit code.
- WASI preview1 subset with explicit capability grants (preopened dirs, no network by default).
- Limits enforced and tested: memory, fuel or CPU time, wall clock, output size.
- Instance pooling or snapshotting, so cold start goes below the M1 number.
- Benchmarks against baselines (wasmtime in a container, gVisor, Firecracker if feasible): cold start, throughput, RSS, image size.

## AOT: compiled execution (done 2026-12-21)

Between M2 and M3. ADR 0009, accepted 2026-12-20: blessed runtimes (CPython, QuickJS) run AOT by
default, from `.aot` files built in CI; any other wasm is interpreted unless the caller passes
`--aot`. Tasks: the GitHub milestone "AOT: compiled execution" (#144–#153).

- `--input-disk` out of the product CLI; the input header's AOT mark; the aot kernel with sealed
  exec.
- `wamrc` pinned, run without root in its own jail; opt-in `--aot` with a per-user cache; `--aot`
  pools.
- The blessed list and its `.aot` files built in CI; blessed runtimes AOT by default.
- ADR 0009's security tests (decision 10), and its deferred measurements on the Pi.

## M3: Security evaluation (in progress, due 2027-01-03)

Goal: evidence for "without compromising isolation", written up as a technical report. The plan,
accepted on 2026-12-21, is in `m3-proposal.md`. Its issues are #179–#189.

- Threat model document (attacker = the submitted module, plus a malicious host-call sequence).
- `tests/security/` escape corpus: path traversal, out-of-bounds memory, resource exhaustion, host-call abuse, timing of limits.
- Continuous fuzzing of the host interface (WASI shims, loader) with crash triage.
- Comparison table of attack surface (syscalls or hypercalls reachable) against the baselines.

## M3.5: a smaller host surface (order decided by Erika, 2026-12-23)

Goal: close the widest gaps the M3 attack-surface table showed, in this order
(`report/wasmbox-tr.md` section 7).

**1. An allowlist of system calls for QEMU once the guest runs (#212).**

- ADR 0010 (accepted): a preloaded library installs the list at the first `KVM_RUN`.
- A corpus of QEMU's rare paths, added to `bench/m3_surface.py`: errors, a full output
  disk, each limit's kill, the pool's handoff and reset, a slot that exits by itself. One
  run on the Pi by Erika (`strace` needs him there).
- The library and the filter behind a flag; tests in `tests/security/qemu/` (a `harness`
  PR); every suite on the Pi both ways; then on by default.
- `bench/m3_surface.py` again on the Pi; cold-start cost from the Pi's bench job.

**2. A smaller machine (#213).**

- What a boot touches: Unikraft's probes on the board, mapped from the guest's source and
  from a trace of the regions a boot reads and writes.
- ADR 0011 (accepted): `virt`'s options remove one region; a QEMU of our own or Firecracker
  would remove the rest. Decided: `highmem=off`, the unused regions named as residue, and
  a spike of Firecracker on the Pi before deciding more.

**3. G2 tier 2: a uid or namespaces per slot (#214)**, after the two above.

- ADR 0012: a uid per slot against user namespaces; what needs root, and when.
  Accepted (2026-12-24) as neither for QEMU: the allowlist closed three of the five
  residue items, and tier 2 proper goes with Firecracker's jailer in M3.6.
- Erika's steps in `design/erika.md`; tests for each item of G2's residue it closes.

Erika's part, kept small: accept or edit each ADR; sign the `harness` PRs (one per item at
best); two sessions on the Pi (the corpus, and one rerun of the surface script after items 1
and 2 together); start the bench job by hand once per item.

Rough time: item 1 three to four days, item 2 two to three, item 3 three to four, the Pi
and the reviews included.

## M3.6: Firecracker as the monitor (decided by Erika, 2026-12-24; after M3.5)

Goal: on KVM hosts, run the unikernel under Firecracker instead of QEMU; keep QEMU where
there is no KVM. The spike (ADR 0011, decision 3) showed the product's code runs under it
on the Pi, in about 70 ms from start to exit against 253 ms, behind a handful of devices
against QEMU's 46.

In order:

1. The design, ADR 0013: which monitor where, one kernel or two, containment, the pool (#237).
2. `wasmbox run` under Firecracker, the cold path (#238).
3. Containment of the Firecracker process: jail, system calls, cgroup (#239).
4. Limits, AOT and the security suites under Firecracker on the Pi (#240).
5. Benches with the bench's method, and what happens to the pool (#241).
6. The attack surface under Firecracker, the threat model and the report (#242).

## M4: Confidential WASM execution with attestation (deferred)

**Deferred** (Erika, 2026-12-26): Arm CCA is not pursued beyond simulation, which gives no
performance numbers, and the Pi 4's TrustZone is no substitute (the report, section 9). The
draft is kept below as it was.

Goal: run modules in a confidential VM and prove which code ran.

- ADR on the TEE target: Arm CCA (Realms) emulation vs. x86 SEV-SNP/TDX hardware. The Pi 4 and the M4 have no CCA hardware, so this likely means FVP/QEMU emulation, or cloud hardware.
- Measured boot of the unikernel and the module hash in the attestation evidence.
- Verifier that checks the evidence before releasing secrets or inputs.
