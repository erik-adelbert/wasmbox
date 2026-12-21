# M3 plan: security evaluation

**Accepted by Erika on 2026-12-21, with the decisions in §4.** M3 is a study, not a definitive
evaluation. Its deliverable is a technical report Erika can publish (`report/wasmbox-tr.md`),
due **Sunday 2027-01-03**. Its issues are #179–#189, under the GitHub milestone "M3: Security
evaluation".

Goal (unchanged): evidence for "without compromising isolation". In M3 the attacker is the
submitted module, whether interpreted, `--aot` or a blessed runtime's script, plus any sequence
of host calls it can make.

## 1. Where each draft item stands

| Draft item | What exists | What's missing |
|---|---|---|
| Threat model | `design/threat-model.md`, updated for AOT as shipped (#152). Still "draft for review" | Your review and acceptance; what M3 finds, folded back in |
| `tests/security/` escape corpus | WASI surface, grants, grants over WasmBox's state, run I/O and `--memory`, CPU limits, the pool, QEMU's jail, W^X, AOT (kernel, `wamrc`, cache, blessed runs and suites) | No systematic WASM trap corpus in either mode (out-of-bounds loads and stores at every width and boundary, `memory.grow` edges, bulk memory, tables, `call_indirect`, stack exhaustion). No host-call abuse with hostile pointers and lengths for each allowlisted import. The latency of limits is unmeasured |
| Continuous fuzzing with crash triage | Nothing (threat model G9) | Fuzz targets, a CI job, corpora, a triage rule |
| Attack-surface comparison against the baselines | The baselines exist for performance (#45: iwasm, wasmtime native, rootless Podman, gVisor, Firecracker) | Counts of the syscalls, devices and VM exits each subject exposes to hostile code |

## 2. Proposed acceptance criteria

1. **Trap corpus.** `tests/security/traps/` generates modules from a table of cases, each
   crossing one check, and runs every case on the product kernel (interpreted) and the aot kernel
   (`--aot`). Each case must end as `trap`, with WAMR's exception named, no output past what the
   module wrote before it, and a `:rw` grant left untouched. The cases:
   - load and store at every width at `size - width + 1`, `size` and `2^32 - 1`, with and without
     an offset;
   - `memory.grow` past `--memory` and to the edge, then accesses on either side of it;
   - `memory.copy`, `memory.fill` and `memory.init` across the end of memory;
   - `table.get` and `table.set` out of range, `call_indirect` out of range, into an empty slot and
     with the wrong type;
   - recursion until the stack runs out, `unreachable`, integer division by zero and `INT_MIN / -1`.

   This runs on TCG and KVM in CI.
2. **Host-call abuse corpus.** Every allowlisted WASI import is called with hostile arguments:
   pointers and lengths past the end of memory or wrapping it; `iovec` arrays that are huge,
   overlapping or pointing outside memory; fds that are closed, never opened or preopened
   directories used as files; paths that are long, contain NUL or `..`, or pass through symlinks
   in grants. Each call must return an errno or trap, and the guest and host must stay intact (the
   next check in the same run passes). Both modes.
3. **Limit latency.** For `--timeout`, `--cpu-ms`, `--max-output` and `--memory`, how long a module
   keeps running after its limit is crossed: the distribution over at least 20 runs on the Pi, in
   `bench/results/`, with one bound per limit agreed with you and checked by a test.
4. **Fuzzing.** Targets for every parser of attacker bytes (G9):
   - WAMR's wasm loader and its AOT loader, with WasmBox's patches, on Linux under libFuzzer;
   - the guest's input-disk and grant-tree unpackers (their C, built for Linux);
   - the host's output parser and copy-back extractor (Python, with atheris or Hypothesis).

   A scheduled CI job on GitHub's runners, never the Pi, keeps its corpora between runs. Each
   crash becomes an issue with a minimised reproducer and lands as a regression case in item 1 or
   2. The criterion is every target running continuously for a week with every crash triaged, not
   zero crashes.
5. **Attack-surface table.** For each baseline subject:
   - the host syscalls reachable from hostile code: the seccomp allowlist where there is one, and
     the set seen with `strace -f -c` over the corpus;
   - the devices the guest sees;
   - for VMs, the classes of VM exit a guest can cause.

   This goes in `bench/results/` and a section of `design/threat-model.md`. Podman, gVisor and
   Firecracker run on the Pi, by you, as for #45.
6. **The threat model accepted,** with M3's findings in it.

## 3. Proposed issues

| # | Issue | Runs on |
|---|---|---|
| 1 | `test(security)`: WASM trap corpus, interpreted and `--aot` | CI, TCG and KVM |
| 2 | `test(security)`: WASI host-call abuse corpus | CI, TCG and KVM |
| 3 | `perf(bench)`: limit latency on the Pi | manual bench |
| 4 | `test(fuzz)`: WAMR's wasm and AOT loaders under libFuzzer | GitHub runners |
| 5 | `test(fuzz)`: the guest's input and grant unpackers | GitHub runners |
| 6 | `test(fuzz)`: the host's output parser and copy-back extractor | GitHub runners |
| 7 | `ci`: scheduled fuzzing, corpora kept, crashes become issues | GitHub runners (harness PR) |
| 8 | `docs(security)`: attack-surface method; WasmBox's own rows | sandbox and Pi |
| 9 | `perf(bench)`: attack-surface rows for the baselines | the Pi, by you |
| 10 | `docs(security)`: threat model updated with M3's findings, for acceptance | — |

## 4. Decisions (Erika, 2026-12-21)

1. **G2 tier 2 stays out of M3,** as M3.5 or the start of M4, unless the attack-surface table
   shows it matters (#188).
2. **Fuzzing is plain:** libFuzzer and atheris in our own workflow, pinned.
3. **The fuzzing budget is one hour a night** on GitHub's arm64 runners.
4. **Limit-latency bounds are set after a first measurement** (#181).
5. **M3 ends on Sunday 2027-01-03** with the report. Criterion 4's "every crash triaged" becomes
   "triaged as far as time allows". Any crash left open is listed as open in the report.

## 5. Schedule

| When | Work | Erika |
|---|---|---|
| Dec 21–22 | Trap and host-call corpora (#179, #180), one harness PR; latency bench (#181) | Sign the corpora PR |
| Dec 22–23 | Fuzz targets (#182–#184) and the nightly workflow (#185), one harness PR, so the first night runs Dec 23 | Sign the fuzz PR |
| Dec 23–27 | Attack-surface method and WasmBox's rows (#186); triage each night's crashes | One manual bench run (latency, diskstats); baseline rows on the Pi (#187) |
| Dec 28–31 | Latency bounds; G2 tier 2 assessment (#188); the threat model and the report draft (#189) | — |
| Jan 1–3 | Edits from Erika's review; the last nights' fuzzing folded in | Review the report |

The calendar turns on Erika's signatures (about four harness PRs, one at a time) and on what the
fuzzing finds.
