# Fuzzing (M3)

libFuzzer targets for the code that parses hostile bytes. Plain libFuzzer under
AddressSanitizer and UBSan, in a pinned image (`fuzz/Dockerfile`), with no network at run time.

## WAMR's loaders (#182)

`targets/load.c` loads each input with `wasm_runtime_load`, instantiates it with WASI as the
guest does, and tears it down. Nothing runs: loading and instantiation are what parse the
module. It is built twice, so each campaign stays on one loader:

- `fuzz-wasm`: inputs that start with the wasm magic, the interpreter's loader. This is the
  attacker's input in WasmBox.
- `fuzz-aot`: inputs that start with the AOT magic, the AOT loader. WasmBox never loads an
  `.aot` the attacker supplies (ADR 0009), so its findings are defence in depth.

The build is WAMR at `unikernel/pins.sh`'s commit with `unikernel/patches/wamr-*.patch`
applied and the product's WAMR configuration plus AOT, for Linux in place of Unikraft. The
platform layer differs from the guest's; the loaders are the same code.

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
(fork mode), so one input doesn't end a run. Two things are recorded without failing the run:

- UBSan reports, one line per site in `ub-TARGET.txt`. Its alignment check is off: WAMR
  stores unaligned on purpose, which AArch64 allows.
- Out-of-memory inputs (`oom-*`): the loader sizes some allocations from counts in the file.
  In the guest the allocation fails against the VM's fixed RAM and the load is refused.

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
