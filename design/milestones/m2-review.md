# M2 review: a complete WASM execution platform

For Erika, before M3 starts (2026-12-19). M2's issues are closed (#37–#45, #62, #83, #94, #95)
except #105, whose measurement is done and whose decision is ADR 0008 (proposed, §6). Everything
below links to its evidence; nothing here is new work.

## 1. Acceptance criteria

| Criterion (`design/milestones/README.md`) | Status | Evidence |
|---|---|---|
| Host CLI/API: module + args + stdin + limits in, stdout/stderr/exit code out | **met** | `wasmbox run MODULE [ARGS]` (#38): argv, env, stdin, `--json` result with status, code, byte counts, accel, timeline. Input and output cross the VM boundary on two virtio-blk disks (ADR 0004, `unikernel/io-format.md`). `unikernel/tests/test_run.py` (81 checks) |
| WASI preview1 subset with explicit capability grants, no network by default | **met** | ADR 0007: an import allowlist checked at load (preview1 without `proc_raise` and without WAMR's socket extension), no NIC and no network stack in the guest. `--dir` grants are copied in, and `:rw` ones copied back after a validated archive (#59, #61, #63). `tests/security/wasi/` |
| Limits enforced and tested: memory, fuel or CPU time, wall clock, output size | **met** | `--memory` (#39), `--cpu-ms` for every run and `--fuel` on the fuel kernel (ADR 0005, #55), `--timeout`, `--max-output` (#57). `tests/security/runio/`, `tests/security/limits/`, `test_run.py` |
| Pooling or snapshotting, cold start below the M1 number | **met** | ADR 0006: a pool of paused, unbooted QEMUs, each used once. M1's 277 ms (QEMU spawned directly, to hello) against 62 ms from `cont` to the module's result on a paused slot (`paused`). End to end through the CLI: 257 ms pooled, 430 ms cold (§3). `unikernel/tests/test_pool.py` (34 checks), `tests/security/pool/` (26, with cgroups) |
| Benchmarks against baselines: cold start, throughput, RSS, image size | **met** | #45: `bench/m2_baselines.py`, seven subjects on the Pi (WasmBox cold and pooled, iwasm, wasmtime natively, in rootless Podman, under gVisor, in Firecracker), `bench/results/m2-baselines-20261218T164401Z-2101ddc1eca9.json`. Run by you outside CI (§4.4) |

## 2. What a run guarantees, and how it is tested

On every `unikernel` run: TCG on GitHub's arm64 runners, KVM on the Pi. M1's guest guarantees
(§2 of `m1-review.md`) all still hold and are still tested.

| Property | Tests |
|---|---|
| A crafted input disk is refused before the module runs, and the output disk isn't written | `tests/security/runio/` (one per rule of `io-format.md`) |
| A module can't forge its result through its output | `runio/`, `forge` |
| `--memory` holds for initial memory and for `memory.grow` | `runio/` |
| An infinite loop stops on `--fuel` and on `--cpu-ms`; a `random_get` loop stops on `--cpu-ms`; the wall clock stops the rest | `tests/security/limits/` |
| Output past `--max-output` stops the module (`output-limit`); host memory follows the cap, not the flood | `test_run.py`, checked for QEMU on the Pi |
| Only allowlisted WASI imports load; preview1's socket calls fail on every fd; no NIC, no socket syscall | `tests/security/wasi/test_wasi.py` |
| A grant can't be escaped (`/dev`, another grant, absolute paths); a read-only grant can't be written | `wasi/test_grants.py` |
| A `:rw` grant comes back only from a run that ended cleanly, through a validated archive; hostile archives leave the directory unchanged | `wasi/test_grants.py` (#62) |
| A pool slot is used once; a `:rw` write never reaches the next run; `random_get` differs between slots | `tests/security/pool/test_slots.py` |
| A slot's limits come from the run, never above the slot's ceilings; a run needing more goes cold | `pool/test_slots.py`, `test_pool.py` |
| A slot's QEMU runs under seccomp (`-sandbox on`), in its own cgroup (`memory.max`, `pids.max`, OOM kills it whole), and dies with the pool | `test_pool.py`, `pool/test_slots.py` |

## 3. Numbers (the Pi 4, KVM)

From `main` after #108 (run 50436208417) unless stated otherwise: medians of 15, THP as the host
has it (today's default).

| | M1 | M2 |
|---|---|---|
| QEMU spawned directly, to the module's result | 277 ms (to hello) | 236 ms (`base`); 62 ms from `cont` on a paused slot |
| `wasmbox run` hello, end to end | — | cold 430 ms, pooled 257 ms |
| A run's QEMU peak RSS | 82 MiB | 69 MiB (46 MiB with THP off, ADR 0008) |
| A paused slot | — | 27 MiB anonymous (22 MiB with THP off) |
| Refilling 2 slots | — | 265 ms |
| `cpu_work`, 2000 rounds | — | 4.17 s; the fuel kernel +14%; iwasm at the same `-O2` +1% (#94) |

Against the baselines (#45, hello to its result line; memory is the run's cgroup peak):
WasmBox pooled 346 ms and 58 MiB, rootless Podman 449 ms and 20 MiB, gVisor 545 ms and 19 MiB,
Firecracker 551 ms and 57 MiB. Compute is WAMR's interpreter: 2.07 s against 82–94 ms for
wasmtime anywhere (22–25×). On disk, the kernel, QEMU and the CLI take 31.7 MiB.

The baselines time hello to its result line, from an earlier commit. On the cold-start bench's
own measure (the CLI's spawn to its exit), #83's fixes took the pooled path from 458 to 257 ms.

## 4. Known gaps, and what each means for M3

1. **The pool's limits hold against the guest, not against an escaped QEMU.** Slots run under
   the pool's uid; seccomp, the cgroup and PDEATHSIG contain QEMU, but a QEMU escape reaches the
   pool's user. *For M3:* the threat model must say so; per-slot uids or user namespaces are the
   next step if it matters.
2. **Compute is the interpreter's.** 22–25× slower than wasmtime (ADR 0003 deferred AOT).
   *For M3:* AOT in the guest brings back the W^X question (M1 gap 1): it rests on a Unikraft
   assertion.
3. **The CLI is Python:** about 150 ms of the pooled path is Python's start and imports. A
   static Go CLI is #100, when you judge the CLI stable.
4. **Baselines run by hand.** Rootless containers can't mount `/proc` inside the runner's
   sandbox, so #45 runs from your account (`design/erika.md` 6e), and gVisor needs a temporary
   AppArmor profile (removed after the run, 2026-12-19).
5. **One host, mostly one run per result.** Every number is the Pi 4 (GICv2). Results record
   machine, kernel, commit and toolchain; spreads are in the JSONs.
6. **THP's default is open:** ADR 0008 (§6).
7. **The unikernel keeps WAMR's `assert()`s on** (no `NDEBUG`), on purpose (M1 gap 1). It costs
   little: within about 1% of iwasm at `-O2` (#94).

## 5. Process notes

- **Reviews kept mattering.** Fresh-context reviews caught, among others: a racy test that
  needed your signed fix (#89), a stat-match race on the kernel (#97), a wrong KiB/MiB
  conversion and a misattributed time cost (#109), a test that leaked a looping QEMU (#107),
  and a wrong AppArmor undo order in your instructions (#93).
- **Main's bench job caught what the sandbox couldn't:** #107's second pool reused the first's
  cgroup name. The sandbox has no delegated cgroup, so only the Pi ran that path (fixed in
  #108, within the hour).
- **Harness PRs waited only on your signature:** one in M2 (#89), signed the same day.
- **No force-push, no hook bypass.** A rebase that would have needed a force-push was redone as
  a merge of `main`.

## 6. Decisions for you

1. **Accept M2 as done**, with #105 closed by your decision on ADR 0008.
2. **ADR 0008** (proposed): QEMU without transparent huge pages by default on Linux. A third
   less memory per running VM for about 6 ms on the pooled path. If you accept it, the change
   is one PR (the default, the flag set in the CLI's own process, the tests that invert).
3. **M3:** accept, edit or reorder the draft in `design/milestones/README.md` (threat model,
   escape corpus, fuzzing the host interface, attack-surface comparison). Gap 1 belongs in its
   threat model.
4. **Still optional:** make `unikernel / kvm` a required check. Not decided since M1.
5. **#100 (Go CLI):** yours to schedule.
