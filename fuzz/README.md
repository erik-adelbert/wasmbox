# Fuzzing (M3)

libFuzzer targets for the code that parses bytes it didn't write. Plain libFuzzer under
AddressSanitizer and UBSan for the C, atheris (libFuzzer driving Python) for the host's
parsers, in a pinned image (`fuzz/Dockerfile`), with no network at run time.

## WAMR's loaders (#182)

`targets/load.c` takes each input through what the guest does to a module before running it
(`unikernel/app/main.c`): `wasm_runtime_load`, a walk of the imports and the exports, the WASI
arguments, instantiation with the guest's stack size and no app heap, then teardown. No module
code runs: WAMR runs a start function and an exported `_initialize` or `__post_instantiate`
inside instantiation, so a module that has one is loaded and inspected but not instantiated.
It is built twice, so each campaign stays on one loader:

- `fuzz-wasm`: inputs that start with the wasm magic, the interpreter's loader. This is the
  attacker's input in WasmBox.
- `fuzz-aot`: inputs that start with the AOT magic, the AOT loader. WasmBox never loads an
  `.aot` the attacker supplies (ADR 0009), so its findings are defence in depth.

The build is WAMR at `unikernel/pins.sh`'s commit with `unikernel/patches/wamr-*.patch`
applied and the aot kernel's WAMR configuration, for Linux in place of Unikraft.
`fuzz/build.sh` stops if its WAMR defines differ from `unikernel/app/wamr-sources-aot.uk`'s,
the platform's aside. The product kernel, which takes the attacker's wasm, is the same
configuration without AOT. The platform layer differs from the guest's; the loaders are the
same code. The build and the seeds need a Linux arm64 host (the seeds run the `wamrc` bundle).

```
unikernel/build.sh && unikernel/build-wamrc.sh   # the seeds' modules and compiler
fuzz/build.sh                                    # the targets and the seed corpora
fuzz/run.sh wasm 3600                            # one hour; exits 1 on a finding
fuzz/run.sh aot 3600
fuzz/run.sh input 3600                           # also input-aot, tree
```

Everything lands in `$WASMBOX_WORK/fuzz/`: `bin/` (with `build.txt`: commit, patches,
compiler), `seeds/`, the growing `corpus/`, `crashes/`, a log and the list of
undefined-behavior sites for each target.

**Seeds** (`seeds.py`): the test modules, `hello.wasm`, and the trap and host-call corpora's
modules; for `fuzz-aot`, each of those compiled by the product's `wamrc` in its jail.

**What counts as a finding.** A crash, an AddressSanitizer report, a leak in WAMR, or a load
that takes over 10 s: the input is saved and `run.sh` exits 1. The campaign goes on past it
(fork mode), so one input doesn't end a run. `run.sh` decides by the saved files, not by
libFuzzer's exit code, and a saved finding fails every later run until its file is moved
away. Two things are recorded without failing the run:

- UBSan reports, one line per site in `ub-TARGET.txt`, collected by replaying the corpus in
  one process after the campaign. Its alignment check is off: WAMR stores unaligned on
  purpose, which AArch64 allows.
- Out-of-memory inputs (`oom-*`), when a worker passes its 2 GiB limit.

**Large allocations.** The loaders size some allocations from counts in the file. Here an
allocation over 256 MiB fails, so the loader's own failure path runs, as it would against a
guest's fixed RAM. That the guest refuses such a load is not tested here.

**Reproducing.** Run the target on the saved input, in the image:

```
docker run --rm --network none -v "$WASMBOX_WORK/fuzz":/f \
  -e ASAN_SYMBOLIZER_PATH=/usr/lib/llvm-19/bin/llvm-symbolizer \
  "wasmbox-fuzz:$(git hash-object fuzz/Dockerfile | cut -c1-12)" \
  /f/bin/fuzz-aot /f/crashes/aot/crash-…
```

**Local patches.** `fuzz/build.sh` also applies any `$WASMBOX_WORK/fuzz/local-patches/*.patch`,
to try a fix before it is in `unikernel/patches/`, and names them in `bin/build.txt`. A build
with one is not the product's WAMR.

## The guest's parsers (#183)

The guest parses two things the host wrote: the input disk and, inside it, the tree region of
directory grants (`unikernel/io-format.md`). The host builds both, so these parsers are the
guest's defence against a wrong or compromised host tool, not the attacker's first target.
The targets run the guest's own files, unchanged: `unikernel/app/uk_runio.c` and
`uk_grants.c`, and Unikraft's `lib/ukcpio/cpio.c` at the pinned commit. `fuzz/shim/` stands
for the Unikraft interfaces they use: block devices in memory, the descriptor table, the
allocators, and the guest's root as a directory in `/tmp`. `targets/runio_unit.c` and
`grants_unit.c` include the guest's files to reach their file-scope state and to send their
paths to the shim.

- `fuzz-input` (`targets/input.c`): one input is an input disk. `runio_init` reads the
  header, argv, env, the module and the tree region. A refused disk gets its refused status.
  An accepted one has its tree region checked, its stdin read to the end, then output:
  stream writes, tree records as a copy-out writes them, and the status. By the input, the
  writes stay within the output disk or go past its cap. Header versions 1 and 2, as the
  product kernel.
- `fuzz-input-aot`: the same built with `WASMBOX_AOT`, header version 3, as the aot kernel.
- `fuzz-tree` (`targets/tree.c`): one input is a tree region. `grants_check`, then
  `grants_mount` (lib/ukcpio extracts each archive, handed over in a buffer of exactly its
  size), then `grants_copy_out` as after a module's exit, three times: with a large budget,
  with a 600-byte one, and onto an output disk that fails.

What they check beyond the sanitizers; each failure is a finding:

- **Devices:** no request outside a device or over its request size, no write to the input
  disk.
- **The output log:** the disk holds exactly what the calls should leave. A record per
  write, in order, with the bytes written. Past the cap, the write that crossed it is cut
  short and nothing follows. A tree record is refused only when it doesn't fit the disk.
  One status record with the kind and code given, truncated if and only if output was
  dropped, and zero after it.
- **stdin** gives its region's bytes, compared with the disk.
- **Paths:** everything the extractor and the copy-out walk touch is under `/grants`, with
  no `..` component.
- **Links:** a tree region the check accepts never asks the extractor for a symbolic or hard
  link.
- **Round trip:** only read-write grants are written back, each as an archive or a skip
  record, within the budget, and with a skip record when the output disk fails. An archive
  written back passes the guest's own archive check and holds the entries that went in,
  with their bytes. The entries are compared when no name comes twice in the archive that
  went in (lib/ukcpio then renames a directory aside).
- A failed `UK_ASSERT`.

Not covered:

- the kernel command line's parsing in `main.c`;
- Unikraft's block and filesystem layers: the shim replaces them. The filesystem under the
  extractor is Linux's, with the owner's access bits kept so the run goes on. A name over 255
  bytes or a path near `PATH_MAX` fails there, so the extractor's longest-path branches run
  differently than on ramfs;
- `make_readonly`'s effect: the shim's mount has no read-only state;
- the copy-out's limit of 16384 entries (a 1 MiB input holds fewer) and an output disk that
  fails after its first record;
- the copy-out through the real `runio_tree` and the output disk together: `fuzz-tree` has
  its own `runio_tree`, and `fuzz-input` calls the real one with records of its own.

**Seeds:** input disks and tree regions from the host's own builders (`wbio.build_input`,
`wbio.build_tree`).

## The host's parsers (#184)

The host treats the output disk a guest leaves as hostile (`unikernel/io-format.md`, Trust):
a module that broke out of WAMR writes it as it likes. Two atheris targets run the host's own
module, `unikernel/host/wbio.py`, as the repo has it:

- `targets/output.py`: one input is an output disk, through `parse_output` (with and without
  a small `--max-output`), then `copy_back` for each grant the disk has tree records for.
- `targets/archive.py`: one input is the archive a guest wrote back for a read-write grant,
  through `copy_back` alone. The input's first two bytes cut it into spans, so the reader's
  crossing from one tree record to the next runs without 256 KiB chunks.

There are no sanitizers for Python, so the checks are the targets' own
(`targets/hostfuzz.py`):

- **No exception** from `parse_output`, and none but a refusal (`GrantError`) from
  `copy_back`.
- **The parse** is what a second reading of the format gives for the same bytes: the
  streams' bytes, each grant's spans and skip record, the status. That reading is written in
  the target from `io-format.md`, apart from `wbio`'s code.
- **Copy-back** refuses exactly the archives a second reading of ADR 0007's rules refuses. A
  refusal leaves the grant as it was. A success leaves exactly the archive's tree: its
  directories, its files with their bytes and modes (0644 or 0755, one link), nothing else,
  and the counts returned are the tree's. Nothing else is left in the grant's parent
  directory either way.

The second readings follow the same documents as `wbio` and were written by the same author:
they catch a slip in either, not a rule both got wrong or left out. Both accept a stream
record after a tree record and a status record at any offset, and neither lets a skip record
void its grant's earlier records (the CLI does that, `wbcli.py`).

In `output.py` a tree chunk is 64 bytes, not the guest's 256 KiB (`wbio.COPY_OUT_CHUNK`, set
by the target), so a grant's second and later records fit in an input.

Not covered:

- the CLI around them (`wbcli.py`): which grants are copied back and when, the messages;
- a grant with more than 4 KiB of data (the targets' `--dir-out-max`, small so the budget
  check is in reach) or an archive over 64 KiB, so not the 16384-entry limit;
- the swap's failure paths (a rename that fails, a grant that isn't a directory any more);
- writes outside the grant's parent directory, unless they also change what the grant holds;
- races with another process in the grant's parent directory.

**Seeds** (`fuzz/seeds.py`): output disks laid out with the host's own structs, a status of
each kind, stream and tree records, records at the caps' edges; archives the extractor takes
and a few it must refuse.

```
python3 -I fuzz/seeds.py "$WASMBOX_WORK"   # with fuzz/build.sh, or alone after the builds above
fuzz/run.sh output 3600
fuzz/run.sh archive 3600
```

atheris has no fork mode, so these run in one process; after a finding the runner starts
again for the time left. PyPI has no arm64 wheel of atheris: the image builds its pinned
source release offline, against the image's clang and Debian's pybind11.

## The nightly run (#185)

`.github/workflows/fuzz.yml` runs every target each night on a GitHub arm64 runner, never the
Pi: `fuzz/nightly.sh`, 57 minutes of fuzzing in all (wasm 20, aot 10, output 7, the others 5
each), after the builds the seeds need. The corpora carry over in the Actions cache.
`gh workflow run fuzz -f scale=10` runs a tenth of that.

### Findings

The repository is public, and a finding may be a vulnerability in someone else's code, whose
disclosure isn't the workflow's to make. So:

- the job's log has one line per target: its time, whether it found something, and counts;
- `fuzz/report.sh` opens one issue per target with findings (label `needs-erika`), or
  comments on the open one. It names the target and the run, nothing else;
- every night's saved inputs, fuzzers' logs and undefined-behavior sites are uploaded only
  encrypted with `age` to the public key in the repository variable `FUZZ_AGE_RECIPIENT`
  (`design/erika.md`, 6g). Without a usable key nothing is uploaded: run the target locally;
- the cache is public as well, and UBSan's reports don't stop a campaign, so a corpus can
  hold an input that reaches an undefined-behavior site. `fuzz/clean.sh` replays each corpus
  file alone, UBSan halting, and holds back (out of the cache, into the encrypted upload)
  every one that doesn't exit 0. The AOT loader has known sites in its relocation code, so
  much of its corpus is held each night and it gains less from the cache than the others;
- the job fails on a finding, and on a target that didn't run. Undefined-behavior sites
  alone don't fail it: the log gives their count.

A crash directory doesn't carry over between nights, so a bug still there is found again
(when the fuzzer reaches it again) and its issue gets a comment. Triage is by hand, as far
as time allows: reproduce locally, fix or report upstream, add a regression case to
`tests/security/`, close the issue.

## Found so far

- #192: three unchecked fields in the AOT loader, fixed by
  `unikernel/patches/wamr-aot-bounds.patch` and tested by
  `tests/security/aot/test_aot_loader.py`.
- #197: four more in the AOT loader, in the same patch and test: an element segment's
  table index, checked only by an assertion; an imported-memory count with no array behind
  it; a table's initial size over its maximum, which lets instantiation write past a
  growable table's storage; a symbol table's length past its section. The loader isn't
  hardened against hostile `.aot` files, and more findings of that kind are likely.
- The interpreter's loader: nothing in the first five-minute runs.
- The guest's parsers: nothing in five-minute runs of each target (20 to 29 million
  executions each). With the guest's archive name check disabled, `fuzz-tree` reports a `..`
  path within seconds; six bugs planted in copies of the guest's files are each reported
  within 30 seconds.
- The host's parsers: nothing in five-minute runs of each target (1.4 million and 0.6
  million executions). Of nine bugs planted in copies of `wbio.py`, eight are reported within 45 seconds.
  The ninth (`..` allowed as a name component) has no effect: such a name's parent isn't an
  earlier directory, or the name itself already exists (`mkdir` and `O_EXCL` fail).
