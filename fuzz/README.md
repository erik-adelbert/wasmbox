# Fuzzing (M3)

libFuzzer targets for the code that parses hostile bytes. Plain libFuzzer under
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

## Found so far

- #192: three unchecked fields in the AOT loader, fixed by
  `unikernel/patches/wamr-aot-bounds.patch` and tested by
  `tests/security/aot/test_aot_loader.py`.
- The AOT loader isn't hardened against hostile `.aot` files, and keeps yielding findings of
  that kind (an element segment's table index, checked only by an assertion; an
  imported-memory count with no array behind it). Further fixes are collected and land
  together.
- The interpreter's loader: nothing in the first five-minute runs.
