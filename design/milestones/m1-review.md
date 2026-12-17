# M1 review: Unikraft + WAMR "hello"

For Erika, before M2 starts (2026-12-17). M1's issues are all closed (#13–#17, #24, #28).
Everything below links to its evidence; nothing here is new work.

## 1. Acceptance criteria

| Criterion (`design/milestones/README.md`) | Status | Evidence |
|---|---|---|
| `make m1-build` builds a unikernel from pinned Unikraft + WAMR | **met** | `unikernel/` (#26, #27): Unikraft `RELEASE-0.21.0`, lib-musl, WAMR-2.4.6 by commit, musl and WASI SDK by sha256, Debian image by digest |
| `make m1-run` boots it under QEMU (TCG here, KVM on the Pi), prints `hello from wasm` | **met** | `unikernel` workflow, every run since #27: `run.sh: ok (tcg)` on GitHub arm64, `run.sh: ok (kvm)` on the Pi |
| CI on the Pi records size, boot-to-first-output and peak RSS to `bench/results/` | **met, with a name change** | `bench` job (#32); `bench/results/m1-20261217T030541Z-f3f3c83e5d47.json` (#33). One file per run, named by date and commit, not the single `m1.json` the milestone text names |
| Baselines: the same module under `wasmtime` and WAMR `iwasm` on Linux | **met** | same file: `iwasm` from the same WAMR commit and flags, `wasmtime` v51.0.1 pinned by sha256 |
| ADR on WAMR's execution mode | **met** | ADR 0003 (accepted): fast interpreter, no JIT in the guest, AOT deferred to M2 under conditions. ADR 0002 (accepted): WAMR as a native Unikraft app |

## 2. What the guest guarantees, and how it is tested

Each line is checked on every `unikernel` run, under TCG and under KVM on the Pi.

| Property | Tests |
|---|---|
| A module can't read files: no preopens, raw WASI calls refused | `escape`, `wasi_escape` |
| Memory out-of-bounds traps (incl. edge and 32-bit wrap) | `oob`, `oob_edge`, `oob_wrap` |
| Deep recursion traps (wasm and native stack checks) | `recurse`, `tight hello` |
| Memory growth ends in a clean refusal, and host allocations still work or fail cleanly at that point | `grow`, `heapoom` (#28) |
| A module can't forge the verdict (random per-run tag on the kernel command line) | `forge`; also `exit256`, `nonl` |
| A module that never ends is stopped (wall-clock timeout, the only CPU limit) | `loop` |
| W^X: no code runs from heap or mmap memory, `.text`/`.rodata` can't be written, our mapping layer refuses exec | `tests/security/wx/` (8 tests, #30); fails as it should with paging off |

## 3. Numbers (Pi 4, KVM, medians of 20 interleaved runs)

| Runtime | to `hello` | to exit | peak RSS | file |
|---|---|---|---|---|
| WasmBox unikernel (QEMU + KVM) | 277 ms | 300 ms | 82 MiB | 1.48 MiB (QEMU not counted) |
| `iwasm` on Linux | 12.5 ms | 14.2 ms | 1.8 MiB | 320 KiB |
| `wasmtime` on Linux | 62 ms | 68 ms | 21 MiB | 64.8 MiB |

Every time includes ~12 ms of spawn overhead (`helper_true_ms`). The unikernel's first console
output comes at 258 ms: most of its cost is QEMU's start and the guest's boot, not WAMR. Its RSS is
QEMU's plus the guest RAM it touched (256 MiB configured). These set M2's "cold start below the M1
number" target.

## 4. Known gaps, and what each means for M2

1. **W^X on heap/mmap memory rests on a Unikraft assertion.** `ukvmem` misclassifies an exec fault
   as a read; only an assertion stops it, so assertions must stay on. An upstream report is on hold
   at your request. *For M2:* fine while we stay on the interpreter; it matters if AOT comes back.
2. **Cold start is QEMU + boot.** 258 ms before the first output. *For M2:* the cold-start target
   needs a lighter VMM path (fewer devices, smaller RAM, quieter boot) or pooling/snapshots, which
   M2 already lists.
3. **RAM is committed up front and sized by hand.** 256 MiB per guest, linear memory populated, a
   16 MiB heap reserve, `memory.grow` peaks at old + new. *For M2:* memory limits become a per-run
   parameter instead of a constant.
4. **One module per boot, path fixed at build/run time, no args/stdin.** *For M2:* the host
   CLI/API item.
5. **The only CPU limit is the host's wall-clock timeout.** *For M2:* fuel or CPU time.
6. **Build pinning is partial.** Top-level Debian packages by exact version (apt-checked), their
   dependencies float with the base image; the image bytes aren't checked to be reproducible.
   snapshot.debian.org would fix it but is unreachable from the sandbox's build containers.
7. **Test-only hook kept** (`WASMBOX_TEST_CFLAGS`, command line only) for the `tight` kernel,
   against #15's "drop it": a second app directory would duplicate the glue.

## 5. Process notes

- **Workflow changes need you to push.** The sandbox token has no `workflow` scope, so every
  `.github/workflows/` change (4 in M1) waited for your push and signature. That worked, but it is
  the main serial step.
- **Auto-merge doesn't wait for the Pi.** Only `check` and `gate` are required; PR #29 merged before
  its KVM job ran (it passed afterwards). You chose to keep that; I watch the Pi job after merge.
- **One local-tree incident:** a `git stash` during a rebase briefly lost your uncommitted
  `design/erika.md` tick; it was recovered the same minute, and I no longer stash in the shared tree.
- **Reviews mattered.** Fresh-context reviews caught a forgeable verdict, an overclaimed OOM fix
  (#28), a measurement artefact (peak RSS inherited across `exec`) and loose W^X checks.

## 6. Decisions for you

1. **Accept M1 as done**, with the name change in §1 (one results file per run).
2. **M2:** accept, edit or reorder the draft in `design/milestones/README.md`. Suggested first
   issues from the gaps above: host CLI with args/stdin/limits (gaps 3–5), then cold start (gap 2).
3. **Optional:** make `unikernel / kvm` a required check (it would block fork PRs, which never run
   on the Pi).
4. **Still open from M0:** #8–#11 (harness follow-ups, all need your signature).
