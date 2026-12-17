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

### Results (Pi 4, KVM)

The results are in `m2-coldstart-20261217T215034Z-b77156cff834.json`: medians of 15 interleaved runs. That run is the PCI-free kernel, with the banner still on.

**Two changes became defaults:**

1. **No PCI bus (#65).** #49's virtio bus pulled in virtio-PCI through a Kconfig `imply`, and the guest then scanned PCI. With QEMU's highmem, the scan covers 256 buses: 8192 config reads, each an exit to QEMU, plus a 256 MiB ECAM window mapped.
   - The first run (#64) had a `highmem=off` variant (16 buses). It cut the whole run by 140 ms.
   - With PCI gone, the run to the module's exit line dropped from 400 to 249 ms, and `highmem=off` gains nothing.
   - M1's own command dropped from 437 to 289 ms (277 at M1).
   - `build.sh` now refuses a config that has the PCI bus.
2. **No boot banner.** It is about 400 characters, each one written as an exit to QEMU. Removing it saves 11 ms (249 to 238 ms) and 13 ms to `main`.

**What doesn't help:**
- **Guest RAM** from 64 MiB to 4 GiB: within a few ms. Neither QEMU nor the guest touches memory it doesn't use.
- **`acpi=off`, `-no-user-config`, `highmem=off`:** noise.
- **No disks** saves 16 ms, but the run disks are the I/O path (ADR 0004).
- **M1's `-nographic`** costs 64 ms more than wasmbox's `-nodefaults -serial stdio`: its default devices and monitor mux.
- **The kernel file's size** costs about 9.7 ms per MiB: padding the Image to 16 MiB adds 140 ms. QEMU reads the file and copies it into guest RAM at reset. The 1.6 MB kernel pays about 15 ms of that.

**Where the 238 ms go now.** Base run, banner off:

| Phase | ms | Source |
|---|---|---|
| QEMU before the VM exists | ~154 | `t_main_ms` minus the guest's counter at `main` |
| QEMU's remaining setup, then the guest's early boot (page tables, heap, IRQs) | ~42 | guest counter minus guest monotonic clock |
| Guest from time init to `main`: vfs, initrd, virtio | ~21 | guest monotonic clock, banner off |
| The module (`hello.wasm`) and its status record | ~18 | `t_done_ms` minus `t_main_ms` |
| Shutdown and QEMU's exit (after the result) | ~25 | `t_exit_ms` minus `t_done_ms` |

For QEMU alone, `qemu-alone` measures 182 ms to ready: spawn to the reply to `qmp_capabilities`, with the machine built and the kernel loaded but no guest running. So about two thirds of the run is QEMU starting: the process, the accelerator, the board and loading the kernel. It happens before any guest code runs, and a lighter guest can't remove it. That is #44's job: a pool of pre-booted guests removes both QEMU's start and the guest's boot, while a snapshot restore would still pay QEMU's start.

The split between the first two rows assumes that the virtual counter starts when KVM creates the VM. That is about 28 ms before QEMU is ready (154 against 182 ms), so the second row also holds QEMU's last setup: device reset, and copying the kernel and initrd into guest RAM. The guest's early boot on its own is under 42 ms.
