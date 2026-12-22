# Fuzzing (M3)

libFuzzer targets for the code that parses bytes it didn't write. Plain libFuzzer under
AddressSanitizer and UBSan, in a pinned image (`fuzz/Dockerfile`), with no network at run time.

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
