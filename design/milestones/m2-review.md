# M2 review: a complete WASM execution platform

**Signed off by Erika on 2026-12-20: M2 is done.**

For Erika, before M3 starts (2026-12-19). M2's issues are closed (#37–#45, #62, #83, #94, #95)
except #105, whose measurement is done and whose decision is ADR 0008 (proposed, §6). Everything
below links to its evidence; nothing here is new work.

## 1. Acceptance criteria

| Criterion (`design/milestones/README.md`) | Status | Evidence |
|---|---|---|
| Host CLI/API: module + args + stdin + limits in, stdout/stderr/exit code out | **met** | `wasmbox run MODULE [ARGS]` (#38): argv, env, stdin, `--json` result with status, code, byte counts, accel, timeline. Input and output cross the VM boundary on two virtio-blk disks (ADR 0004, `unikernel/io-format.md`). `unikernel/tests/test_run.py` (79 checks under TCG, 82 under KVM in CI) |
| WASI preview1 subset with explicit capability grants, no network by default | **met** | ADR 0007: an import allowlist checked at load (preview1 without `proc_raise` and without WAMR's socket extension), no NIC and no network stack in the guest. `--dir` grants are copied in, and `:rw` ones copied back after a validated archive (#59, #61, #63). `tests/security/wasi/` |
| Limits enforced and tested: memory, fuel or CPU time, wall clock, output size | **met** | `--memory` (#39), `--cpu-ms` for every run and `--fuel` on the fuel kernel (ADR 0005, #55), `--timeout`, `--max-output` (#57). `tests/security/runio/`, `tests/security/limits/`, `test_run.py` |
| Pooling or snapshotting, cold start below the M1 number | **met on the pooled path** | ADR 0006: a pool of paused, unbooted QEMUs, each used once. M1 took 300 ms from QEMU's spawn to its exit; a pooled `wasmbox run`, the whole product path from the CLI's spawn to its exit, takes 257 ms, and a paused slot gives the result 63 ms after its input is written and `cont` sent. A cold `wasmbox run` (430 ms) is above M1: it adds the CLI's Python (about 150 ms) to a QEMU boot. `unikernel/tests/test_pool.py` (39 checks on the Pi, with cgroups), `tests/security/pool/test_slots.py` (26) |
| Benchmarks against baselines: cold start, throughput, RSS, image size | **met** | #45: `bench/m2_baselines.py`, seven subjects on the Pi (WasmBox cold and pooled, iwasm, wasmtime natively, in rootless Podman, under gVisor, in Firecracker), `bench/results/m2-baselines-20261218T164401Z-2101ddc1eca9.json`. Run by you outside CI (§4.4) |

## 2. What a run guarantees, and how it is tested

On every `unikernel` run: TCG on GitHub's arm64 runners and KVM on the Pi, except the pool's
rows, which need a host QEMU and run only on the Pi (`kvm` job; the cgroup checks need its
delegated cgroup). M1's guest guarantees (§2 of `m1-review.md`) all still hold and are still
tested.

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

From `main` after #108 (run 50436208417) unless stated otherwise: medians of 15 (`cpu_work`: 5),
THP as the host has it (today's default). M1's and M2's commands differ (M1: `-nographic`,
256 MiB, timed to the `hello` line through a helper; M2: wasmbox's `-nodefaults -serial
stdio`, guest RAM sized for the run), so compare spawn-to-exit rows.

| | M1 | M2 |
|---|---|---|
| QEMU spawned directly, to its exit | 300 ms | 261 ms (`base`); with M1's `-nographic`: 327 ms |
| A paused slot, from writing the input and `cont` to the result | — | 63 ms |
| `wasmbox run` hello, the CLI's spawn to its exit | — | cold 430 ms, pooled 257 ms |
| A run's QEMU peak RSS | 82 MiB (256 MiB guest RAM) | 69 MiB cold, 161 MiB guest RAM; 69 MiB pooled, 256 MiB (46 MiB with THP off, ADR 0008) |
| A paused slot | — | 27 MiB anonymous (22 MiB with THP off) |
| Refilling 2 slots | — | 265 ms |
| `cpu_work`, 2000 rounds | — | 4.17 s; the fuel kernel +14%; iwasm on Linux at `-O2`, +0% to +4% across its builds and two runs (#94) |

Against the baselines (#45, medians of 10, hello from the spawn to its result line; memory is the
run's cgroup peak):
WasmBox pooled 346 ms and 58 MiB, rootless Podman 449 ms and 20 MiB, gVisor 545 ms and 19 MiB,
Firecracker 551 ms and 57 MiB. Compute is WAMR's interpreter: 2.07 s against 82–94 ms for
wasmtime anywhere (22–25×). On disk, the kernel, QEMU and the CLI take 31.7 MiB.

The baselines are from an earlier commit and another measure. On the cold-start bench's own
(the CLI's spawn to its exit), #83's fixes took the pooled path from 458 to 267 ms; it is 257 ms
in the latest run.

## 4. Known gaps, and what each means for M3

1. **The pool's limits hold against the guest, not against an escaped QEMU.** Slots run under
   the pool's uid; seccomp, the cgroup and PDEATHSIG contain QEMU, but a QEMU escape reaches the
   pool's user. *For M3:* the threat model must say so; per-slot uids or user namespaces are the
   next step if it matters.
2. **Compute is the interpreter's: 22–25× slower than wasmtime.** ADR 0003 deferred AOT to M2,
   to be reconsidered if the Pi measurements show the interpreter's cost dominating M2's
   workloads. On `cpu_work` it does. Its conditions still apply: W^X in the guest (M1 gap 1, a
   Unikraft assertion), WAMR's `mprotect` results checked, `wamrc` pinned and in the threat
   model as trusted code. That decision is yours (§6).
3. **The CLI is Python:** about 150 ms of the pooled path is Python's start and imports. A
   static Go CLI is #100, when you judge the CLI stable.
4. **Baselines run by hand.** Rootless containers can't mount `/proc` inside the runner's
   sandbox, so #45 runs from your account (`design/erika.md` 6e), and gVisor needs a temporary
   AppArmor profile (removed after the run, 2026-12-19).
5. **One host, mostly one run per result.** Every number is the Pi 4 (GICv2). Results record
   machine, kernel, commit and toolchain; spreads are in the JSONs.
6. **THP's default:** ADR 0008, accepted 2026-12-19: off where it applies.
7. **The unikernel keeps WAMR's `assert()`s on** (`gen-wamr-sources.sh` drops `-DNDEBUG`, as in
   every test so far). Their cost was never isolated; with the VM, compiler and libc
   differences together, WasmBox runs `cpu_work` within a few % of iwasm at `-O2` (#94).
8. **`tests/security/README.md` doesn't list `pool/`** yet. It is protected: a `harness` PR.

## 5. Process notes

- **Reviews kept mattering.** Fresh-context reviews caught, among others: a stat-match race on
  the kernel (#97), a wrong KiB/MiB
  conversion and a misattributed time cost (#109), a test that leaked a looping QEMU (#107),
  and a wrong AppArmor undo order in your instructions (#93).
- **Main's bench job caught what the sandbox couldn't:** #107's second pool reused the first's
  cgroup name. The sandbox has no delegated cgroup, so only the Pi ran that path (fixed in
  #108, within the hour).
- **Harness PRs:** twelve in M2 (#52, #55, #57, #59, #61, #63, #64, #70, #72, #80, #81, #89),
  each waiting for your signed lock commit. #89 fixed a racy security test that #90's change
  exposed (3 of 3 runs failed); you signed it the same day.
- **No force-push, no hook bypass.** A rebase that would have needed a force-push was redone as
  a merge of `main`.

## 6. Decisions for you

1. **Accept M2 as done**, with #105 closed by your decision on ADR 0008.
2. **ADR 0008** (proposed): QEMU without transparent huge pages by default on Linux. A third
   less memory per running VM, for about 6 ms on the pooled path and 26 ms cold (about 14 ms
   of it how #107 sets the flag, which the ADR removes). If you accept it, the change is one PR:
   the default, the flag set in the CLI's own process, unpinned runs taking any slot, the tests
   that invert, and the bench METHOD.
3. **M3:** accept, edit or reorder the draft in `design/milestones/README.md` (threat model,
   escape corpus, fuzzing the host interface, attack-surface comparison). Gap 1 belongs in its
   threat model.
4. **AOT (ADR 0003):** its M2 trigger is met (the interpreter dominates compute). Keep the
   interpreter for M3, or plan AOT under ADR 0003's conditions.
5. **`unikernel / kvm` stays optional:** Erika decided on 2026-12-19 not to make it a required
   check. Claude watches the Pi jobs after merge and fixes forward.
6. **#100 (Go CLI):** yours to schedule.
7. **Housekeeping:** `STATE.md` still lists `www.musl-libc.org`'s approval rule, unused, to remove;
   `design/erika.md` 6e's one-time Pi setup box is unticked though the baselines ran.

## 7. Since the review (2026-12-20)

What merged after this review (#110), so the M2 you sign is today's `main`. Sections 1–6 stand
as written; this changes no acceptance criterion.

**§6, the decisions:**
1. Accepting M2: still yours.
2. ADR 0008: accepted and implemented (#118, #119): THP off by default where it applies.
3. M3's draft: still yours. Its first item, the threat model, exists (#127, below).
4. AOT: decided. ADR 0009, AOT as a product execution mode, accepted 2026-12-20 (#117; amended in #127, #131–#134, #136, #138, #140; accepted in #141).
   Blessed runtimes (CPython, QuickJS) run AOT by default from `.aot` files built in CI; any
   other wasm is interpreted unless the caller passes `--aot`. Its work goes in its own
   milestone, between M2 and M3 (Erika, 2026-12-20): "AOT: compiled execution",
   `design/milestones/README.md`, issues #144–#153.
5. `kvm` stays optional: unchanged (#120).
6. #100: unchanged.
7. Housekeeping: the `www.musl-libc.org` rule and erika.md 6e's box are still yours.

**Security, on every run since (§2 gains these rows):**

| Property | Tests |
|---|---|
| A cold run's QEMU runs under seccomp too, not only a slot's (#128; the threat model found the gap, G1) | `unikernel/tests/test_pool.py` (on the Pi) |
| On a Linux host, every host QEMU (not the Docker fallback), cold or pooled, runs in a Landlock and seccomp jail: a filesystem allowlist, no network, no Unix socket connects, no ptrace, no changes to the user's files' metadata (#137, G2 tier 1) | `tests/security/qemu/test_confine.py` (as many checks as each kernel supports: 24 in the dev sandbox, 25 on GitHub's runners, 22 on the Pi, where the host refuses ptrace to everyone), `test_pool.py` |
| A `:rw` grant over WasmBox's own state (its code, work directories, kernel, pool) is refused, and any grant over the pool's directory (#134, G3) | `tests/security/wasi/test_state.py` |

**§4, the gaps:**
- Gap 1 (an escaped QEMU reaches the pool's user): tier 1 is closed by the jail. What it leaves,
  and tier 2 (a uid per slot or namespaces, which need root), is G2 in
  `design/threat-model.md`, deferred to M3.
- Gap 2 (compute): AOT measured on the Pi (#121, #130): 16–22× the interpreter on the work,
  10–13× end to end; `wamrc` takes 194 s for QuickJS and 12 min for CPython, hence blessed
  runtimes built ahead (ADR 0009).
- Gap 8: `tests/security/README.md` lists `pool/` (and now `qemu/`).
- New: **the guest threat model**, `design/threat-model.md` (#127): assets, attackers, layers
  L1–L5, and gaps G1–G15 with their status.

**Process:** benchmarks run only on demand and weekly, never per merge (#129, Erika);
`bench/README.md` says so.
