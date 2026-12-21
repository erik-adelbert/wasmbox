# AOT review: compiled execution

**Signed off by Erika on 2026-12-21: the AOT milestone is done.**

For Erika, before M3 starts (2026-12-21). The milestone "AOT: compiled execution" (ADR 0009,
accepted 2026-12-20) has all ten issues closed (#144–#153). Everything below links to its
evidence; nothing here is new work.

## 1. Acceptance criteria

| Criterion (`design/milestones/README.md`) | Status | Evidence |
|---|---|---|
| `--input-disk` out of the product CLI; the input header's AOT mark; the aot kernel with sealed exec | **met** | #154: only the test launcher takes `--input-disk`, and it refuses an AOT-marked disk on the aot kernel. #155: input header v3 carries the AOT mark. #156: the aot kernel boots only marked disks, the others refuse them. #157: execute is granted once per guest, during the load, then sealed. #158 tests the loader's separate-mapping path. `tests/security/aot/test_aot_kernel.py` (51 checks under TCG, 48 under KVM) |
| `wamrc` pinned, run without root in its own jail; opt-in `--aot` with a per-user cache; `--aot` pools | **met** | #161: the `wamrc` bundle pinned by its `SHA256SUMS`. #162: `wamrc`'s own Landlock and seccomp jail, a syscall allowlist, no threads, rlimits, killed with the CLI. #163: `--aot` compiles with fixed flags into a 0700 per-user cache, re-hashing entries on every read; `:rw` grants over the cache are refused. #164: `--aot` pools. `test_wamrc.py` (56, plus 1 when the spike's `.aot` is present), `test_aot_cli.py` (30 cold, 33 through a pool on the Pi) |
| The blessed list and its `.aot` files built in CI; blessed runtimes AOT by default | **met** | #165: `unikernel/blessed.json` (protected) pins QuickJS and CPython, wasm and `.aot`, size and sha256, and the bundle. CI rebuilds the same `.aot` bytes on GitHub's arm64 runner as in the sandbox. #168: a matching wasm boots its pinned `.aot`, read with `O_NOFOLLOW` and hashed before every boot. A missing `.aot` falls back to the interpreter with a note; anything else in its place is refused. `test_blessed.py` (21), `test_blessed_run.py` (24 under TCG, 27 with a host QEMU) |
| ADR 0009's security tests (decision 10), and its deferred measurements on the Pi | **met** | #171: `test_blessed_suites.py` (22, on TCG and KVM). Blessed CPython and QuickJS keep the interpreted suites' properties. A crafted CPython code object traps on WAMR's bounds or indirect-call check; recursion past the native stack traps on the stack check. #172 and #174: `bench/results/aot-20261221T044343Z-274320791019.json` |

## 2. What a blessed or `--aot` run guarantees, and how it is tested

On every `unikernel` run (TCG in `build-aot`, KVM in `kvm` on pushes to main and bench runs).
Everything M2 guaranteed for interpreted runs (§2 of `m2-review.md`) still holds and is still
tested.

| Property | Tests |
|---|---|
| Only a disk built by the CLI's own path reaches the aot kernel; crafted disks don't boot on it | `test_aot_kernel.py` |
| Native code is executable only while the loader runs, then never again | `test_aot_kernel.py` (sealprobe, aotsep) |
| `wamrc` compiles hostile wasm only in its jail, within its limits, and dies with the CLI | `test_wamrc.py` |
| An `--aot` run uses the CLI's own compile with fixed flags, or a cache entry that still hashes right | `test_aot_cli.py` |
| A blessed run boots exactly the pinned `.aot`; a swapped, linked or truncated `.aot` is refused, never run | `test_blessed_run.py` |
| A wasm one byte off a blessed runtime is not blessed (it runs interpreted) | `test_blessed_run.py` |
| A blessed run keeps the WASI surface, grants, copy-back only after an exit, output caps and framing, `--memory`, `--cpu-ms` and `--timeout` | `test_blessed_suites.py` |
| A script that takes control inside a blessed runtime ends on a WAMR check, framed, within its caps | `test_blessed_suites.py` (samples, not a proof: §4) |

## 3. Numbers (the Pi 4, KVM)

From `aot-20261219T190201Z-c2b53a701a91.json` (#121) and `aot-20261221T044343Z-274320791019.json`
(#153); medians; `bench/README.md` has both runs in full.

| | Interpreted | AOT |
|---|---|---|
| CPython start (`print`) | 3.58 s | 1.16 s |
| CPython work loop (1e6 rounds) | 36.2 s | 2.0 s (18×) |
| QuickJS start | 0.59 s | 0.37 s |
| QuickJS work loop (2e6 rounds) | 16.5 s | 0.99 s (17×) |
| `cpu_work`, 2000 rounds | 4.18 s | 0.20 s (21×) |

- **What bounds checks cost:** 20–50% of the AOT work loops and almost nothing at start. They are
  required, because there are no guard pages.
- **Blessed checks per run:** 0.40 s for CPython (wasm 287 ms, `.aot` 113 ms), 34 ms for QuickJS,
  and a stat for any other module. Kept as is (Erika, #173).
- **A blessed runtime's compile, once per toolchain change, in CI:** on the Pi, CPython takes
  12 min and 3.1 GiB; QuickJS 3 min and 0.7 GiB.

## 4. Known gaps, and what each means for M3

- **G8, a check missing from the native code.** An LLVM or `wamrc` bug that drops a bounds,
  stack or indirect-call check gives the module the guest at EL1, and from there its result and
  its copy-back. `test_blessed_suites.py` samples the checks working. Nothing proves that none is
  missing, which makes this M3's fuzzing and corpus question.
- **G2 tier 2.** An escaped QEMU still runs as the user, inside tier 1's jail. A uid per slot,
  or namespaces, needs root setup on the Pi (M3).
- **G9, no fuzzing.** WAMR's AOT loader and the guest's input parser are new hostile-input
  parsers in the trusted base, and nothing fuzzes them.
- **Blessed runs don't use the pool,** so they pay a cold start: CPython about 1.6 s with its
  checks. That's a promotion for later, if a pattern shows.
- **Deferred by ADR 0009:**
  - background compiles, and `wamrc` in its own microVM;
  - an amd64 build of the bundle;
  - cold-cache costs, unmeasured: the SD card's part is now recorded by the benches (`disk_io`).

## 5. Process notes

- **Testing found a real bug in the product path (#166).** A version 3 input header spilled over
  argv, so AOT runs started with broken arguments. It was found while testing #151 and fixed with
  a regression test.
- **The gate checked the lock against the base's patterns (#167).** A PR that added a protected
  path couldn't pass. Rule 4 now checks the lock by the PR's own patterns, with four new harness
  test cases.
- **CI was reshaped for speed and exposure (#169, #176):**
  - the build is split into M1/M2 and AOT jobs, running in parallel, which halves a PR's TCG stage;
  - benchmark inputs are built only on manual and weekly runs;
  - neither `kvm` nor `kvm-smoke` runs on PRs any more, so the Pi runs only reviewed code or runs
    Erika triggers.
- **Lost exec bits, three times.** File rewrites dropped the mode of `test_gate.sh`,
  `test_blessed_run.py` and `m2_baselines.py`, and #156 dropped `bench/aot.py`'s, which broke the
  AOT bench job until #172. `make check` doesn't look for it yet: a follow-up could check that
  every file CI runs directly is executable.
- **Every code PR had an independent review by a subagent given only the diff.** The exceptions
  were docs, results and a one-line CI condition (#170, #174, #175, #176). The reviews caught real issues:
  - a size-only mutant the test missed, and a FIFO or directory in the `.aot`'s place falling back
    to the interpreter (#168);
  - a step order that would have failed in CI (#169);
  - a misnamed WAMR check, and weak assertions in the adversarial cases (#171).

## 6. Decisions for you

1. **Sign off the milestone.** If you agree, I mark it done in `design/milestones/README.md` and
   close the GitHub milestone, or you close it.
2. **M3's scope**, in a separate proposal (`design/milestones/m3-proposal.md`). It is a draft
   until you accept or edit it, and I create no M3 issues before then.
