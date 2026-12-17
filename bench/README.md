# Benchmarks

Results are JSON files in `bench/results/`, one per run, and each records:
`commit`, `machine` (model, CPU, RAM), `kernel`, `kvm` (true/false), toolchain versions, and the metrics.

Only numbers from KVM-backed hosts (the Pi runner) count. TCG numbers are marked `kvm: false`
and never compared with them.

## M1: hello.wasm (#16, #17)

`bench/m1.py` boots `hello.wasm` under three runtimes on the same host, `--runs` times each
(default 20) after `--warmup` discarded runs (default 3), and writes one JSON file:

| Subject | What |
|---|---|
| `unikernel` | the WasmBox kernel under QEMU + KVM, booted with exactly `unikernel/run.sh`'s command (`run.sh -n`) |
| `iwasm` | WAMR's Linux product, same commit and CMake flags as the unikernel (`bench/build-iwasm.sh`) |
| `wasmtime` | the pinned release (`unikernel/pins.sh`, checked by sha256), compilation cache off |

Metrics per subject:
- **times:** to the first output byte, to the `hello from wasm` line, and to exit;
- **peak RSS:** taken through `bench/rusage.c`. Linux carries `ru_maxrss` across `exec`, so a direct child of Python would report Python's RSS. The helper's floor is recorded as `rusage_floor_kib`;
- **size:** the runtime's file;
- **summary:** each metric has its runs, median, min, max and quartiles.

The method is spelled out in each file's `method` field.

The subjects take turns (one run each, `--runs` rounds), so heat and clock changes hit all of them
alike, and `cpufreq` records the governor and frequency. Every time includes the helper's own cost,
recorded as `helper_true_ms`. A unikernel run counts only with WAMR's tagged `exited with 0` line,
as in `run.sh`. Read the caveats in `method` before comparing subjects: what `t_first_output_ms`
means differs between them, and `size_bytes` leaves out QEMU and glibc.

CI runs it in the `unikernel` workflow's `bench` job on the Pi, after the tests, and uploads the
JSON as the `m1-bench` artifact. Results from a run on `main` are committed here. To run it by
hand on an arm64 host with KVM and QEMU:

```bash
unikernel/build.sh && bench/build-iwasm.sh       # needs Docker, then git, cmake, cc
. unikernel/pins.sh && curl -fsSLO "$WASMTIME_URL"
bench/m1.py --iwasm ~/.cache/wasmbox/unikernel/out/bench/iwasm --wasmtime-tar "$WASMTIME_TAR"
```

Without KVM, `m1.py` refuses; `--allow-tcg` exists for development only and marks the file
`"kvm": false`.

## M2: cold start (#43)

`m2_coldstart.py` splits a product run's time before the module, and tries one change at a time.

**Each run** of `hello.wasm` is timed from just before QEMU is spawned:
- the first console byte;
- the guest's `main at` line (the kernel prints it with `-B 1`, with the guest's own clock);
- the module's `exited with 0` line;
- QEMU's exit.

**Variants.** The base is the command `wasmbox run` launches. Each other variant changes one thing:
- guest RAM: 64 MiB, 1 GiB or 4 GiB;
- the `quiet` kernel, with no boot banner (`unikernel/build.sh quiet`);
- no virtio-blk disks (M1's initrd path);
- M1's `-nographic` console;
- `highmem=off` or `acpi=off`;
- `-no-user-config`;
- the kernel `Image` padded to 16 MiB.

`qemu-alone` starts the same machine with `-S` and stops at QMP's greeting: that is QEMU's own share.

The variants take turns, as in M1, and every run must succeed. CI runs the script in the `bench`
job on the Pi, uploading `m2-coldstart.json` in the `m1-bench` artifact. Without KVM it refuses;
`--allow-tcg` only checks the script (Docker buffers QEMU's output there, so its times mean
nothing).
