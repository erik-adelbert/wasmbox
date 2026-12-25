# Benchmarks

Results are JSON files in `bench/results/`, one per run, and each records:
`commit`, `machine` (model, CPU, RAM), `kernel`, `kvm` (true/false), toolchain versions, and the metrics.

Only numbers from KVM-backed hosts (the Pi runner) count. TCG numbers are marked `kvm: false`
and never compared with them.

**Benchmarks never run per merge; only tests do.** The Pi is one machine, and the tests on every
pull request and merge come first. In CI the benchmark jobs (`bench`, then `aot`) run only in a
manual run of the `unikernel` workflow (Actions → unikernel → Run workflow, or
`gh workflow run unikernel.yml`) and in its weekly run (Mondays, 03:23 UTC), each after that
run's tests. Those runs share one concurrency group that never cancels: a benchmark that has
started always finishes, a later one waits, and pushes don't touch it. (A third run queued
behind a waiting one replaces it: GitHub keeps one waiting run per group.) While a benchmark
runs, it holds the Pi: other runs' `kvm` jobs wait for it. A new benchmark goes into these jobs,
never into the per-merge ones.

**Since 2026-12-23 (ADR 0010):** under KVM on arm64 Linux, `wasmbox run` and `wasmbox pool`
put QEMU under a system-call allowlist from its first `KVM_RUN`. Every bench that launches
through the CLI records what its runs reported in `qemu_filter_cli` (`["on"]` on the Pi);
QEMU started by a bench itself (M1, the cold-start variants) is not filtered. Results
without that field predate the list and are not comparable run for run with those that
have it, until the cost is measured. `bench/m3_surface.py` takes `--qemu-filter off` to
trace without the list, and says which it was in `policy.qemu_filter`.

## M1: hello.wasm (#16, #17)

`bench/m1.py` boots `hello.wasm` under three runtimes on the same host, `--runs` times each
(default 20) after `--warmup` discarded runs (default 3), and writes one JSON file:

| Subject | What |
|---|---|
| `unikernel` | the WasmBox kernel under QEMU + KVM, booted with exactly `unikernel/run.sh`'s command (`run.sh -n`) |
| `iwasm` | WAMR's Linux product, same commit and CMake flags as the unikernel, at its `-O2` (`bench/build-iwasm.sh`; `-Os` before #94) |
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

CI runs it in the `unikernel` workflow's `bench` job on the Pi (manual and weekly runs, after
the tests), and uploads the JSON as the `m1-bench` artifact. Results from a run on `main` are
committed here. To run it by hand on an arm64 host with KVM and QEMU:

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

**Variants.** The base is the command `wasmbox run` launches. Each other variant except `paused` (below) changes one thing:
- guest RAM: 64 MiB, 1 GiB or 4 GiB;
- no virtio-blk disks (M1's initrd path);
- M1's `-nographic` console;
- `acpi=off`, or the machine without `highmem=off` (the product has had it since ADR 0011; runs before that have a `highmem-off` variant instead);
- `-no-user-config`;
- the kernel `Image` padded to 16 MiB.

`paused` is ADR 0006's pooled run, and the one variant that is not a single change from base.
- **The run:** QEMU is spawned with `-S` and QMP on a unix socket. Once it is ready, the clock restarts, the run's input is written in place into the slot's fixed-size disk (header version 2, with its own tag, which the console must show), and QMP `cont` is sent.
- **Its times** are from that restart; `t_ready_ms` is spawn to ready, the pool's refill time. Compare its `t_done_ms` with base's.
- **Left out:** the client-to-pool handoff, and a slot that waited paused for long. `method.paused` in the JSON lists the rest.

`qemu-alone` starts the same machine with `-S` and stops at its reply to `qmp_capabilities`, which comes once the machine is built: that is QEMU's own share.

The variants take turns, as in M1, and every run must succeed. CI runs the script in the `bench`
job on the Pi, uploading `m2-coldstart.json` in the `m1-bench` artifact. Without KVM it refuses;
`--allow-tcg` only checks the script (Docker buffers QEMU's output there, so its times mean
nothing).

**The interrupt controller.** Before the runs, the bench asks QEMU over QMP which GIC it builds for the base command (`query-gic-capabilities` and the GIC devices in `info qtree`) and records it as `gic`. Under KVM, `kvm-arm-gic` is KVM's in-kernel GICv2, backed by the Pi's GIC-400 virtualization interface; `arm_gic` would be QEMU's userspace emulation, an exit to QEMU on every interrupt. The bench warns if KVM runs without the in-kernel GIC. The guest drives a GICv2 only (`CONFIG_LIBUKINTCTLR_GICV2`).

### Results (Pi 4, KVM)

The results are in `m2-coldstart-20261217T215034Z-b77156cff834.json`: medians of 15 interleaved runs. That run's `base` is the PCI-free kernel, still with the banner. Its `quiet` variant is the same kernel without the banner, which is today's product kernel. Since then the script has dropped that variant, because it now matches `base`.

**Two changes became defaults:**

1. **No PCI bus (#65).** #49's virtio bus pulled in virtio-PCI through a Kconfig `imply`, and the guest then scanned PCI. With QEMU's highmem, the scan covers 256 buses: 8192 config reads, each an exit to QEMU, plus a 256 MiB ECAM window mapped.
   - The first run (#64) had a `highmem=off` variant (16 buses). It cut the whole run by 140 ms.
   - With PCI gone, the run to the module's exit line dropped from 400 to 249 ms, and `highmem=off` gains nothing.
   - M1's own command dropped from 437 to 289 ms (277 at M1).
   - `build.sh` refuses a config with the PCI bus.
2. **No boot banner.** It is about 400 characters, each one written as an exit to QEMU. Removing it saves 11 ms (249.1 to 238.1 ms to the exit line) and 13 ms to `main`. `build.sh` refuses a config with the banner.

**What doesn't help, or isn't open to us:**
- **Less guest RAM:** 64 MiB gains nothing over the base's 161 MiB. More RAM costs a little: the exit line is at 254.6 ms with 1 GiB and 256.8 ms with 4 GiB. That extra comes after the VM exists (the guest counter goes from 77 to 83 ms).
- **`acpi=off`, `-no-user-config`, `highmem=off`:** each within 2 ms, which is noise.
- **No disks** saves 16 ms, but the run disks are the I/O path (ADR 0004).
- **M1's `-nographic`** costs 64 ms more than wasmbox's `-nodefaults -serial stdio`. The cause is untested; likely its default devices and monitor.
- **The kernel file's size** costs 9.7 ms per MiB: padding the Image to 16 MiB adds 140 ms. Almost all of that falls before the VM exists (the first byte moves 138 ms, the guest counter 12 ms), so it is QEMU's loading, not the guest. At about 100 MiB/s it is too slow to be a plain file read and copy, and the cause is unexplained. If the cost is linear from zero, the 1.6 MB kernel pays about 15 ms.
- **The rest of #43's list:** `-cpu host` is already the base. QEMU 8.2 has no `microvm` machine for arm64.

**Where the time goes now.** Banner-off kernel; per-run medians, so the rows don't add up exactly:

| Phase | ms | Source |
|---|---|---|
| QEMU before the VM exists | 153 | `t_main_ms` minus the guest's counter at `main` |
| QEMU's remaining setup, then the guest's early boot (page tables, heap, IRQs) | 43 | guest counter minus guest monotonic clock |
| Guest from time init to `main`: vfs, initrd, virtio | 21 | guest monotonic clock |
| The module (`hello.wasm`) and its status record | 20 | `t_done_ms` minus `t_main_ms` |
| **The result, from spawn** | **238** | `t_done_ms` |
| Shutdown and QEMU's exit, after the result | 24 | `t_exit_ms` minus `t_done_ms` |

QEMU alone (`qemu-alone`) takes 182 ms to ready: spawn to the reply to `qmp_capabilities`, with the machine built and the kernel loaded but no guest running. That is 76% of the 238 ms. Even the 153 ms before the VM exists is 64%. Neither part runs guest code, so a lighter guest can't remove it. That is #44's job: a pool of pre-booted guests removes both QEMU's start and the guest's boot, while a snapshot restore would still pay QEMU's start.

### The pooled run (ADR 0006, #44)

`m2-coldstart-20261218T000849Z-6d957dc40cc6.json` adds the `paused` variant (medians of 15 interleaved runs, middle half in brackets):

| | Result | QEMU exit |
|---|---|---|
| `base`, from spawn | 239.8 ms [234.9–241.0] | 264.6 ms |
| `paused`, from writing the input, then `cont` | **62.1 ms** [61.1–63.0] | 87.1 ms |

- **ADR 0006's estimate holds:** about 56 ms predicted, 62 ms measured, a quarter of today's cold run. The guest's first console byte comes 38.7 ms after the clock restarts, `main` at 42.6 ms; the module and exit cost what they do in `base`.
- **Refill:** a slot takes 182.3 ms from spawn to QMP ready, the same as `qemu-alone`. It is off the run's path, but it bounds how fast the pool refills.
- **Every run used the header's parameters:** each console showed the run's own tag.
- **Not in these numbers:** the client's handoff to the pool, and a slot that waited paused for long. The `cli` section measures the first. Guest RAM is sized for `hello`, as in `base`; see `ram-1G` for the cost of a larger slot.

The split between the first two rows of the phase table assumes that the virtual counter starts when KVM creates the VM. That is about 29 ms before QEMU is ready (153 against 182 ms), so the second row also holds QEMU's last setup: device reset and copying the kernel and initrd into guest RAM. A cross-variant estimate puts the guest's own early boot at roughly 15 ms: 217.6 ms to `main`, minus QEMU's 182.5, minus the 21.4 after time init.

**The product path (`cli`, #44):** the same bench runs `wasmbox run hello.wasm` cold and through a `wasmbox pool --size 2`, taking turns, timed from the CLI's spawn to its exit (Python's start included, both alike). It also records each paused slot's memory and the refill time: every paused slot taken at once, until the pool is full again. A pooled run that falls back cold fails the bench. Each run's `steps_ms` (#83) places the CLI's steps (Python's start, imports, argument parsing, the input, the spawn, or the pool's take and its handling of the go, QEMU's end, the output) on the bench's clock, from `wasmbox run --json`'s `timeline`.

`m2-coldstart-20261218T125830Z-4ddffad54e4a.json` (medians of 15 interleaved rounds, middle half in brackets; pool of 2 in its own cgroup):

| `wasmbox run hello.wasm` | CLI, spawn to exit | The run (JSON `seconds`) | Guest RAM |
|---|---|---|---|
| cold | 576.8 ms [571.9–582.2] | 260 ms [256–266] | 161 MiB, sized for the module |
| pooled | **455.1 ms** [451.2–462.7] | **94 ms** [89.5–100.5] | 256 MiB, the pool's `--guest-ram` |

- **#44's target is met where M1 measured it.** M1's 277 ms is QEMU spawned directly, to hello. At that level the pooled path (`paused`) takes 63.3 ms to the module's exit in this run, against 238.1 ms for `base`.
- **Through the CLI, `wasmbox run` itself is now the larger cost.** The pool cuts the run by 166 ms but the whole command by 122 ms: the CLI's own work is about 317 ms cold and 361 ms pooled (Python's start, the input, the pool handoff, the output). #83 breaks it down.
- **A paused slot holds 27.2 MiB of its own memory** (RssAnon, and the slot cgroup's `anon` alike), 35.4 MiB PSS, 48.1 MiB RSS with QEMU's shared pages; the cgroup's file pages are 32 KiB. Of 256 MiB of guest RAM, a slot that ran no guest code has touched about 27 MiB. A pool of N slots costs about 35 MiB × N.
- **Refill:** 2 slots taken at once are replaced in 264.6 ms [261.8–268.5]. A slot is ready about 182 ms after its spawn; the pool sets slots up one after another.
- **No pooled run fell back cold** (0 of 15); the slots had waited 0.4–1 s paused.

**The CLI's own cost (#83).** Two runs of the same bench, before and after #86, which cached the CLI's bytecode (the code moved to `unikernel/host/wbcli.py`) and skipped Python's teardown. Medians of 15 rounds; each step is the time since the one before, on the bench's clock from the CLI's spawn:

| Step | cold, before | cold, after | pooled, before | pooled, after |
|---|---|---|---|---|
| Python's start | 102.7 | 70.1 | 100.5 | 68.5 |
| imports | 163.3 | 99.2 | 163.1 | 98.8 |
| argument parsing | 6.8 | 6.3 | 6.7 | 6.9 |
| pooled: the kernel's identity (its SHA-256) | | | 16.1 | 16.4 |
| pooled: take and input | | | 2.7 | 2.6 |
| pooled: go to the guest's cont | | | 26.8 | 26.0 |
| cold: input and spawn | 7.8 | 7.9 | | |
| the run (QEMU to its reaping) | 257.9 | 263.0 | 95.3 | 102.5 |
| the output | 2.2 | 6.7 | 2.6 | 2.5 |
| teardown | 38.8 | 4.8 | 44.4 | 3.7 |
| **CLI, spawn to exit** | **579.5** | **458.1** | **458.3** | **327.9** |

From `m2-coldstart-20261218T135415Z-156c03afe95d.json` (before) and `m2-coldstart-20261218T142724Z-3ba84b49f776.json` (after); all times in ms.

- **#86 saves 121 ms cold and 130 ms pooled.** With the CLI's bytecode cached, Python starts 32–33 ms sooner and imports take 64 ms less; and the 40 ms teardown is gone.
- **What is left around a pooled run** is mostly Python itself (about 175 ms to parsed arguments). Then come the go-to-cont gap of 26 ms, which comes from the pool spawning the replacement slot before reading the go (#90: see below), and the kernel's SHA-256 at 16 ms.
- **#90 removed the go-to-cont gap:** in `m2-coldstart-20261218T180813Z-2363665ca7a9.json` (CI run 50351459486,
  main after #90), the pool resumes the guest 0.8 ms after the CLI's go, against 24.6 ms before
  (medians of each run's own gap), and a pooled `wasmbox run` takes 293.0 ms from spawn to exit
  (327.9 ms after #86). The refill is unchanged: 262.4 ms [258.6–269.2] for 2 slots.
- **#97 removed the kernel's hash:** in `m2-coldstart-20261218T223446Z-9689cc3a7578.json` (CI run
  50397781421, main after #97), the kernel's identity (parsed to `pool_needs`) takes 1.1 ms,
  against 16.3 ms, and a pooled `wasmbox run` takes 277.2 ms from spawn to exit. Cold: 448.0 ms.
- **#99 cut the imports** (ctypes, hashlib and secrets only where used): in
  `m2-coldstart-20261218T235111Z-1825be75ea90.json` (CI run 50410087683), 80.8 ms against 99.1;
  a pooled `wasmbox run` takes **266.7 ms** from spawn to exit, cold 426.8 ms.
- **Where #83 leaves it:** pooled, 458.3 -> 266.7 ms, of which the guest's run is about 94 ms
  and Python about 150 ms (its start 68 ms, the imports 81 ms). A static CLI, without Python,
  is #100, once the CLI is stable.
- **Not changes:** the cold output step's 2.2 → 6.7 ms comes from subtracting medians while the late steps vary from run to run; the median of each run's own gap is 1.7 ms in both. The run itself is 5–7 ms slower after, with the CPU at 1.4 → 1.2 GHz (`ondemand`) against 1.6 → 1.4 GHz before; #86 changed nothing in the run.

## M2: WasmBox's WAMR against iwasm (#94)

#45's baselines had WasmBox's WAMR 27% faster than iwasm on Linux. `bench/m2_cpu.py` now also times
`cpu_work` natively under iwasm builds that differ from the unikernel one flag at a time, all
built on CI's Ubuntu gcc 13 (`iwasm_builds` in the JSON gives each one's real flags), in turn
with the kernels. `m2-cpu-20261219T004357Z-5f4b648068ae.json` (CI run 50415400600, the Pi under KVM, 2000 rounds, medians of 5):

| `cpu_work`, 2000 rounds | work | against WasmBox's product kernel |
|---|---|---|
| WasmBox (product kernel, `-O2 -mcpu=cortex-a72`, gcc 14) | 4.187 s | |
| iwasm at `-Os` (CMake `MinSizeRel`: iwasm until #94) | 5.671 s | +35.4% |
| iwasm at `-O2` | 4.234 s | +1.1% |
| iwasm at `-O2 -mcpu=cortex-a72` | 4.255 s | +1.6% |
| the same without Ubuntu gcc's FORTIFY, stack protector, stack-clash protection, and with `-fno-semantic-interposition` | 4.082 s | −2.5% |

In this JSON (before #94's change) the key `iwasm` is the `-Os` build and `iwasm-O2` the `-O2`
one; from #94 on, `iwasm` is `-O2` and `iwasm-Os` the old build.

- **`-Os` was the gap:** +35%, against a 3–4% spread between runs.
- **What the VM costs:** the closest native build (`-O2`, A72-tuned, no hardening) is 2.5%
  faster than WasmBox, so the KVM guest, together with gcc 14 against 13 and musl against
  glibc, costs this workload about 2–3%. Plain `-O2` iwasm is within about 1% of WasmBox, its
  hardening offsetting that.
- **Ubuntu's default hardening** with `-fPIC`'s interposition costs iwasm about 4% (no overlap
  between runs); **A72 tuning** changes nothing measurable at 5 runs.
- **Not identical still:** the unikernel builds WAMR without `NDEBUG` (its plain `assert()`
  calls stay on, `unikernel/gen-wamr-sources.sh`), every iwasm build with it; that slightly
  favours native.
- **`iwasm` is now the `-O2` build**, which matches how the unikernel compiles WAMR, so from
  #94 on M1's iwasm start-up and RSS and the baselines' iwasm numbers (start, CPU, size) come
  from it; `iwasm-Os` stays, for comparison with earlier results (#45's baselines among them).

## M2: memory and transparent huge pages (#95)

#45's baselines had 64 MiB in use costing WasmBox 52–54 MiB, where it costs every other subject
64–70. `bench/m2_mem.py` now runs hello and `mem_touch 64` at the same guest RAM (`--memory 80M`),
under KVM and TCG, once as the host runs QEMU and once with `PR_SET_THP_DISABLE` inherited by it
(a probe child shows `THP_enabled: 0` first). `m2-mem-20261219T013352Z-4f10db5c9e3d.json` (CI run 50421408165, the Pi, Ubuntu's THP
`madvise`, which QEMU asks for on guest RAM; QEMU's peak RSS, medians of 5):

| | hello | `mem_touch 64` | 64 MiB in use costs |
|---|---|---|---|
| KVM, the host's THP | 69.2 MiB | 122.0 MiB | 52.8 MiB |
| KVM, THP off | **46.5 MiB** | 110.5 MiB | **64.0 MiB** |
| TCG, the host's THP | 70.9 MiB | 125.8 MiB | 55.0 MiB |
| TCG, THP off | 48.8 MiB | 113.8 MiB | 65.0 MiB |

- **Huge pages were the gap:** the boot touches guest RAM here and there, and each touch backs a
  2 MiB page; the module's memory then lands partly in pages already backed. With THP off,
  64 MiB costs 64.0 MiB. Not KVM's: TCG shows the same. `/proc/vmstat` counts 41 huge-page
  faults per run with THP, none without.
- **The cost of that:** THP adds about 23 MiB to every VM that touches little (hello: 69.2
  against 46.5 MiB), a third of its footprint. Running QEMU without THP is #105 (below).

## M2: QEMU without transparent huge pages, what it costs (#105)

`wasmbox run --thp off` and `wasmbox pool --thp off` (#107) start QEMU with
`PR_SET_THP_DISABLE`. CI run 50436208417 (the Pi under KVM) measured both sides:
`m2-coldstart-20261219T034749Z-c00fba83bfa6.json` (the `cli` and `cli_thp_off` sections, 15 runs each, the pools in delegated
cgroups, no pooled run fell back cold) and `m2-cpu-20261219T034611Z-c00fba83bfa6.json` (`product_thp_off`, 5 runs, interleaved).

| | THP host | THP off | change |
|---|---|---|---|
| **cold run, QEMU's peak RSS** | **69.1 MiB** | **46.4 MiB** | **−22.6 MiB (−33%)** |
| **pooled run, QEMU's peak RSS** | **69.2 MiB** | **45.9 MiB** | **−23.4 MiB (−34%)** |
| a paused slot, anonymous memory | 27.2 MiB | 21.7 MiB | −5.5 MiB (−20%) |
| cold `wasmbox run` hello, end to end | 429.6 ms | 455.3 ms | +25.7 ms (+6%) |
| pooled `wasmbox run` hello, end to end | 257.3 ms | 263.4 ms | +6.1 ms (+2.4%) |
| refill, 2 slots | 265 ms | 270 ms | +5 ms |
| `cpu_work`, 2000 rounds | 4.165 s | 4.189 s | +0.6% |

- **Memory:** a running VM, cold or pooled, is a third smaller; a paused slot a fifth. (Why:
  #95's `/proc/vmstat` counts, above: the guest's sparse first touches each back 2 MiB.)
- **Where the cold run's +25.7 ms goes**, from the JSON's step marks (medians of the
  differences): **+6.7 ms** before the spawn, the CLI loading `ctypes` and libc's `prctl` (#83
  kept that off the default path); **+7.2 ms** in the spawn itself, because `--thp off` adds a
  Python `preexec_fn`, which rules out Python's fast spawn path; **+10 ms** while QEMU lives
  (the two sides' ranges overlap). So about 14 ms is how #107 sets the flag, not THP. Setting
  it in the CLI's own process before the spawn (QEMU inherits it) would drop the pre-exec
  step; the `ctypes` load would remain.
- **Pooled:** +6 to 8 ms from the go to the exit (medians 90.5 against 96.2 ms, `pool_cont` to
  `pool_reaped`), with overlapping ranges: weak evidence of a cost on the product path.
- **Compute:** +0.6% is well inside the 5 runs' spread (3–5%), so no difference is visible.
  `cpu_work`'s working set is small; a module working through a large linear memory may feel
  4 KiB pages' extra TLB misses, which was not measured.
- **Caveats:** one run, and the two sections ran in the order host, then off (`cli_order`, a
  seeded draw); the cpufreq read after each was 1.5 then 1.8 GHz (`ondemand`, one reading
  each: if the host side ran slower, the off side's cost is understated). For cold the
  quartiles don't overlap; for pooled they do (host 255–263, off 260–269 ms).
- Making `off` the default is ADR 0008 (proposed).

## M3.5: the first run under QEMU's allowlist, and what a run costs (#212)

CI run 51418381733 (manual, the Pi under KVM, main at `365101d`) is the first whose benches
ran with QEMU's system-call allowlist on (ADR 0010; `qemu_filter_cli` is `["on"]` in each
result, and `["off", "on"]` in `m2-mem`, whose emulation arms the list doesn't apply to).
The same run passed the host-call corpus under the list, 840/840. Its files:
`m1-20261223T204129Z-365101d5c7e3.json`, `m2-mem-20261223T204238Z-365101d5c7e3.json`,
`m2-cpu-20261223T204612Z-365101d5c7e3.json`, `m2-coldstart-20261223T204749Z-365101d5c7e3.json`,
`aot-20261223T205635Z-365101d5c7e3.json`, `m3-limits-20261223T210115Z-365101d5c7e3.json`.

`wasmbox run` hello, end to end, against the last cold-start result
(`m2-coldstart-20261219T034749Z-c00fba83bfa6.json`, four days and many changes earlier).
**This is not a controlled comparison**: the two runs differ by everything merged between
them, not by the list alone.

| THP host, medians of 15 | 19 Dec | 23 Dec, list on | change |
|---|---|---|---|
| cold `wasmbox run` hello | 429.6 ms | 457.8 ms | +28.2 ms |
| pooled `wasmbox run` hello | 257.3 ms | 284.4 ms | +27.1 ms |
| the CLI's imports (`python_start` to `imported`) | 81.0 ms | 103.0 ms | +22 ms |
| cold: the spawn (`cold_spawn` to `cold_spawned`) | 2.8 ms | 16.0 ms | +13 ms |
| cold: while QEMU lives (`cold_spawned` to `cold_reaped`) | 260.5 ms | 252.5 ms | −8 ms |
| pooled: go to exit (`pool_cont` to `pool_reaped`) | 90.5 ms | 96.3 ms | +6 ms |
| `base` variant (QEMU started by the bench, no list; its command changed too), spawn to exit | 261.2 ms | 255.2 ms | −6 ms |

- **Most of the difference is not the list.** About 22 ms is the CLI's imports, the same
  cold and pooled, list or no list. Under `python3 -X importtime` in the development
  sandbox the CLI's own modules that are new since 19 December are `wbaot` (the AOT path:
  `ctypes`, `hashlib`) and what it loads; not measured on the Pi. It is tracked apart from
  the list.
- **What could be the list's:** the cold spawn's +13 ms (a cold QEMU is now started through a
  Python `preexec_fn`, its jail's, which predates the list; #105 measured such a step at
  about 7 ms. The list's program is built inside that interval too), and +6 ms from go to exit on the pooled path. `base`,
  which no list covers, is 6 ms quicker, but it is no control either: its command gained
  `highmem=off` and QEMU's `-sandbox` between the two runs. The cpufreq read after the `cli`
  section was 1.5 GHz then and 1.8 GHz now, and the sections ran in the opposite order.
- **A same-commit number is still to measure.** `m2_coldstart.py` now runs a third CLI
  section where the list is the default, `cli_filter_off`: the `cli` section again with
  `--qemu-filter off` for the pool and the CLI, the three sections in a seeded random order.
  The next manual run gave the difference between `cli` and `cli_filter_off` on one day,
  one commit (below). The sections run one after the other, so a difference of a few ms (the size
  expected on the pooled path) will sit within the drift between sections, as #105's did.

### The list's own cost, one commit, one run

CI run 51477183473 (manual, the Pi under KVM, main at `6bba32f`) ran the `cli` section
with the list on and again with it off (`cli_filter_off`), 15 runs each
(`m2-coldstart-20261224T021515Z-6bba32f766af.json`; the run's other files carry the same
commit in their names). Order of the sections in this run: list off, then the default,
then THP off.

| `wasmbox run` hello, medians of 15 (quartiles) | list off | list on | difference |
|---|---|---|---|
| cold, end to end | 447.3 ms (444.4 to 453.1) | 461.7 ms (456.8 to 463.9) | +14.3 ms |
| cold: the spawn (`cold_spawn` to `cold_spawned`) | 12.8 ms | 15.9 ms | +3.1 ms |
| cold: while QEMU lives (`cold_spawned` to `cold_reaped`) | 245.9 ms | 256.1 ms | +10.2 ms |
| pooled, end to end | 277.0 ms (272.1 to 284.9) | 284.2 ms (280.5 to 290.1) | +7.2 ms |
| pooled: go to exit (`pool_cont` to `pool_reaped`) | 90.3 ms | 96.8 ms | +6.5 ms |
| pool refill | 259.4 ms | 264.0 ms | +4.6 ms |
| QEMU's peak RSS, cold | 70,564 KiB | 70,560 KiB | none |

- **Cold: about 14 ms, 3%.** The quartiles of the two sections don't overlap. About 3 ms is
  in the spawn (the list's program is built there, and the shim is loaded into QEMU) and
  about 10 ms while QEMU lives.
- **Pooled: about 7 ms, 2.6%, and less sure.** The quartiles overlap, and the sections run
  one after the other, so a few ms is within the drift between sections (#105's caveat).
  All of it is between go and exit, where a pooled QEMU installs the filter and runs under
  it; the steps before the go are the same to within 0.5 ms.
- **The imports are the same with the list on or off** (103 ms both), as expected: that
  cost is #230's, not the list's.
- **Memory: no difference** in QEMU's peak RSS or a paused slot's (27,820 against
  27,784 KiB anonymous).
- Not measured: where the 10 ms while a cold QEMU lives goes (the filter's per-call cost
  against the shim's load and the `ioctl` wrapper). The step marks don't divide it.

`highmem=off` (#213), from the same file and the run before it: the `highmem-on` variant
finishes in 252.9 ms against `base`'s 252.9 ms here, and 252.4 against 255.2 ms on
23 December. No cost to see.

## AOT: what wamrc costs, and large modules (#121)

For ADR 0009's question, whether AOT should be the default, `bench/aot.py` measures on the Pi:
- **`wamrc`'s compile** (wall time, CPU, peak RSS through `bench/rusage`), on the host, without
  the containment ADR 0009 would add. Once per module by default; `--compiles N` (N ≥ 2) also
  checks that it's deterministic. Modules: `cpu_work.wasm` (170 KB) and QuickJS (1.6 MB); CPython
  3.15 (32 MB) only with `--cpython`, which adds about an hour on the Pi.
- **Each module interpreted against its `.aot`**, with a startup workload and a work loop: the
  same argv, environment, grant and guest RAM in both modes, every run's last output line
  checked and equal across modes. CPython runs with its standard library as a read-only
  `--dir` grant.

Inputs:
- `bench/build-wamrc.sh`: `wamrc` from the pinned WAMR, against Ubuntu 24.04's `llvm-19-dev`
  pinned by version. The Pi needs `libllvm19` at the same version (`design/erika.md` §6f).
- `bench/fetch-modules.sh`: QuickJS (quickjs-ng v0.18.0's WASI build) and CPython (3.15.3,
  wasi-sdk 33), pinned by URL and sha256.
- The aot kernel, from `design/research/aot-spike/build-bench.sh`.

A first run in the sandbox (TCG and a fast host, so no numbers to publish) showed the shape:
compiling CPython takes about 70 s there, with `wamrc` peaking at about 3.1 GiB (its VmHWM,
read from `/proc`). The Pi
runner's service has `MemoryMax=6G`.

CI runs it in the `aot` job (manual and weekly runs, after `bench`) and uploads `aot.json` as the
`aot-bench` artifact. The weekly run leaves CPython out; a manual run includes it when its
`cpython` box is ticked (`gh workflow run unikernel.yml -f cpython=true`).

## AOT: what bounds checks and the blessed hashing cost (#153)

Two costs ADR 0009 left to measure on the Pi, both in `bench/aot.py`:
- **`--bounds-checks=1` alone.** Each module is also compiled with `--bounds-checks=0`, the rest of
  the flags as fixed, and runs as a third mode, `aot_nobounds`, in the same rotation, guest RAM
  and input disks as `aot`. `runs.NAME_bounds_cost` holds `aot` minus `aot_nobounds` (start
  and work), the work ratio, and each round's own work difference (`work_s_rounds`: the spread,
  since the medians are a point estimate); `compile.NAME.nobounds` holds that compile and the
  `.aot`'s size. Measurement only: with no guard pages, WasmBox never runs such code.
- **Hashing per blessed run.** The CLI's own functions, timed in-process, page cache warm, after
  one untimed call (`--hash-runs`, default 20):
  - `wbblessed.match()` on each module, a stat and, only on a size match, a read and a sha256;
  - the same read and sha256 without the size check;
  - `wbblessed.read_aot()` on each blessed `.aot`, read and hashed every run, no shortcut.

  This covers cpu_work, QuickJS and CPython's 32.5 MB `python.wasm` (always, even without
  `--cpython`) and the 2.8 MB and 16.2 MB `.aot` files. The A72 has no crypto extensions, so
  sha256 runs in software there. Results land in `hash`. QuickJS and CPython are blessed, so
  `match` hashes them as well: their two figures are the same by construction. What the size
  check saves is the hash of a module that isn't blessed: for a small one, cpu_work's
  `match_ms` (a stat) against its `no_size_check_ms`; for a large one, CPython's
  `no_size_check_ms`. Both are measured with the page cache warm. A first run after a reboot
  also pays the disk read, which isn't measured.

The steps need the blessed `.aot` files (`unikernel/build-blessed.sh`) and CPython's zip
(`bench/fetch-modules.sh`), which CI's merged artifacts hold on bench runs.

**Does the SD card take part?** `bench/aot.py` and `bench/m2_coldstart.py` record each disk's
I/O from `/proc/diskstats` as `disk_io`. They count whole disks only, leaving out loop, RAM and
zram devices. `{}` means no disk I/O at all.
- `aot.py` records it per phase: hash, compile, building the input disks, warm-up, and the
  measured runs.
- `m2_coldstart.py` records it over the variants' measured rounds only; its `cli` sections
  aren't covered.

**Reads are the signal.** Reads during the measured runs would mean the timings include the
card. Writes are only approximate per phase, because the counters cover the whole system (the
runner's logs, journald), and the page cache writes dirty pages back 5–30 s late, so one phase's
writes can land in the next. `filesystems` gives the type and source of what holds the temporary
and work directories, tmpfs or a device, without the mount path. In the sandbox, the measured
runs read nothing.

### Results on the Pi

`aot-20261221T044343Z-274320791019.json`: CI run 50721388070 (manual, `cpython=true`). Pi 4
under KVM, QEMU 8.2.2, `libllvm19` 1:19.1.1-1ubuntu1~24.04.2, governor `ondemand`. 5 runs per
subject and 20 timed calls per hash; medians. The interpreted and AOT figures match #121's
within 4%.

**What `--bounds-checks=1` costs alone** (seconds; work as in #121; the range is each round's
own difference):

| Module | Work, AOT | Work, no bounds checks | Cost | Cost per round | Start cost | `.aot` size |
|---|---|---|---|---|---|---|
| `cpu_work` | 0.196 | 0.131 | +0.065 (+50%) | 0.051–0.074 | −0.002 | 67 KB vs 58 KB (+16%) |
| QuickJS | 0.990 | 0.826 | +0.164 (+20%) | 0.151–0.179 | +0.020 | 2.8 MB vs 2.0 MB (+35%) |
| CPython | 1.993 | 1.590 | +0.403 (+25%) | 0.296–0.458 | +0.076 | 16.2 MB vs 13.0 MB (+25%) |

- **Bounds checks cost 20–50% of the work loops**, almost nothing at start. With them, AOT
  still runs these loops 16–21× faster than the interpreter (without: 20–32×).
- **They also lengthen the compile:** 4.5, 194 and 719 s with them; 3.4, 111 and 486 s without.
- **This is not a choice.** WasmBox has no guard pages, so without the checks a module's loads
  and stores would reach the whole guest (ADR 0009 decision 5). The figure is the price of
  that design, and what guard pages could someday save.

**What hashing costs per run** (ms; the CLI's own functions; page cache warm). sha256 runs at
100–145 MB/s on the A72, in software:

| | Bytes | Time |
|---|---|---|
| `match()`, `cpu_work` (not blessed; the size check stops it at a stat) | 170 KB | 0.02 |
| the same, read and hashed without the size check | 170 KB | 1.7 |
| `match()`, QuickJS (blessed: read and sha256) | 1.6 MB | 14.7 |
| `match()`, CPython (blessed: read and sha256) | 32.5 MB | 287 |
| `read_aot()`, QuickJS `.aot` | 2.8 MB | 19.4 |
| `read_aot()`, CPython `.aot` | 16.2 MB | 113 |

- **A blessed CPython run pays about 0.40 s of checks before QEMU starts:** 287 ms on the wasm
  and 113 ms on the `.aot`. That is a third on top of its 1.16 s AOT start (the bench boots
  from prepared disks, so its start figure doesn't include them). A blessed QuickJS run pays
  34 ms, 9% of its start.
- **The size check is what keeps other modules cheap.** A module whose size matches no blessed
  runtime costs a stat. Without the check, a 32.5 MB module would pay 288 ms, at about
  110 MB/s.
- **The wasm's hash only selects the `.aot`** (decision 11: the wasm isn't packed), while the
  `.aot`'s hash is what keeps the native code pinned. Erika kept both hashes on every run
  (2026-12-21, #173). A per-user match cache is the fix if M3 shows start latency matters.

## M3: how long a module runs past its limits (#181)

`bench/m3_limits.py` crosses each limit with a generated module, cold, interpreted and `--aot`,
20 runs each in a rotated order:
- **`--timeout 2`:** a module spinning forever. The overshoot is the run's `seconds` minus 2.
- **`--cpu-ms 1500`:** the same module. The overshoot is QEMU's CPU time minus 1500 ms; the CLI
  polls it every 20 ms.
- **`--max-output 64K`:** a module writing 4 KiB forever. Recorded: the bytes received (the cap
  counts the output disk's framing, so 65,408 bytes of stdout fit), and the stop cost against
  a module that writes one chunk under the cap and exits.
- **`--memory 4M`:** a module growing memory one page at a time until `memory.grow` returns
  -1. It must reach exactly 64 pages: the limit is synchronous.

The bench stops if a limit doesn't hold, or if `--cpu-ms`'s RLIMIT_CPU backstop is what stopped
QEMU. It records `disk_io` and `filesystems` like the AOT bench. It is a step
of the Pi's `aot` bench job, on manual and weekly runs.

Results (`bench/results/m3-limits-20261222T224144Z-5f6617818e57.json`, 20 runs each, cold):

| Limit | Interpreted | AOT |
|---|---|---|
| `--timeout 2`: seconds past the limit, median (range) | 0.014 (0.009–0.016) | 0.012 (0.009–0.017) |
| `--cpu-ms 1500`: QEMU CPU ms past the limit, median (range) | 41 (22–48) | 40.5 (22–47) |
| `--max-output 64K`: most stdout bytes received | 65,408 | 65,408 |
| `--memory 4M`: pages reached before `memory.grow` fails | 64 of 64 | 64 of 64 |

- The time and CPU limits are polled from the host: a module runs 9 to 17 ms past
  `--timeout` and 22 to 48 ms of CPU past `--cpu-ms` (the poll is every 20 ms; QEMU's own
  exit is in the figure). AOT and the interpreter don't differ.
- The output and memory limits are exact: the cap is the output disk's size (65,408 bytes
  of stdout fit under 64 KiB with the framing), and `memory.grow` fails at the limit's page.
- Stopping a flooding module costs 2 to 3 ms over a module that writes one chunk and exits.
- Bounds (#181, agreed by Erika): 100 ms for each of the two polled limits, asserted under
  KVM by `tests/security/limits/test_cpu.py`, interpreted; the other two are exact and
  already tested (`runio/`, `traps/`).

## M2: AOT, the spike (#111)

CI run 50445322945 (#114's, the Pi under KVM, 5 runs interleaved with the other subjects):
`m2-cpu-20261219T054134Z-0be6b5cc525f.json`. `cpu_work` at 2000 rounds ran on the aot kernel
(the product plus WAMR's AOT runtime and the W^X-patched loader, #112) as wasm and as
`cpu_work.aot`. `wamrc` 2.4.6 compiled the `.aot` with LLVM 19, using
`--target=aarch64v8 --cpu=cortex-a72 --bounds-checks=1 --stack-bounds-checks=1 --disable-simd`
(the JSON's `aot_build`).

| | work (2000 rounds) | 0 rounds (boot, load, exit) | total |
|---|---|---|---|
| product kernel, interpreted | 4.117 s | 0.273 s | 4.390 s |
| aot kernel, interpreted | 4.085 s | 0.259 s | 4.344 s |
| **aot kernel, `cpu_work.aot`** | **0.191 s** | 0.257 s | **0.448 s** |

- **AOT does the work 21× faster than the interpreter** (−95.3%), on the same kernel.
- **No measurable slowdown from adding the AOT runtime to the interpreter:** −0.8%, inside
  a run-to-run spread of 1–3% (2000-round totals 4.370–4.433 s on the product kernel,
  4.330–4.466 s on the aot kernel). A cost of 1–2% isn't ruled out.
- **Against wasmtime (Cranelift), comparable, within the noise.** By ratio across runs, #45's
  baselines gave wasmtime 4.55% of WasmBox's interpreted work time (94.3 ms against
  2072 ms); AOT here is 4.64% of the product's. But that wasmtime figure is a difference of
  two medians and good to only about ±7%. The same file's other wasmtime subjects
  (Firecracker 82.5 ms, Podman 85.3 ms, gVisor 92.2 ms) would put AOT 2–17% behind. The
  baselines also used another run and round count. A direct comparison needs both in one
  run.
- **Loading the `.aot`:** nothing visible at 0 rounds, at a resolution of about 10–20 ms
  (median 0.257 s against 0.259 s interpreted; QEMU CPU 233 ms against 242 ms). That
  comparison includes the delivery path, since only the AOT arm uses `--input-disk`. The
  module is small (66,964 bytes), so cold start with a large module is still unmeasured.
- **Reproducible:** CI's `cpu_work.aot` (sha256 `a67c50ccd7e83e2c3e817a0cf628cf4ff7224ef4a0b6bf7fd43b0e451db07640`, in the JSON's
  `aot_build`) is byte for byte the one built in the sandbox from the same inputs.
- **What isn't measured:** the host-side `wamrc` compile (a per-module cost the cache
  amortises), and anything but `cpu_work`.

These are spike numbers. The guest's AOT path is still test-only (an input disk built
beforehand), and the product path waits for ADR 0009.

## AOT on the Pi: results (#121)

`aot-20261219T190201Z-c2b53a701a91.json`: CI run 50518728405 (#125's merge on `main`), the Pi 4
under KVM, QEMU 8.2.2, `libllvm19` 1:19.1.1-1ubuntu1~24.04.2, 3 compiles and 5 runs per
workload, governor `ondemand` at 1.8 GHz before and after. Medians. The compiles vary by under
1%; the runs by up to 13% (max − min over the median), the most on the short `cpu_work` and
QuickJS runs. `work` is a difference of two medians, so it is noisier still.

**What `wamrc` costs**, on the Pi itself (not contained yet, ADR 0009 decision 6). Every compile
gave the same bytes.

| Module | wasm | `.aot` | Wall time | Peak RSS |
|---|---|---|---|---|
| `cpu_work` | 170 KB | 67 KB | 4.3 s | 86 MiB |
| QuickJS | 1.6 MB | 2.8 MB | 194 s | 705 MiB |
| CPython 3.15 | 32.5 MB | 16.2 MB | 719 s (12 min) | 3.1 GiB |

CPU time is 99.7% of wall time: `wamrc` ran on one core. Peak RSS is the largest of the three.

**What AOT gives** (seconds; `work` = median(work) − median(start), same guest RAM per module):

| Module | Start, interpreted | Start, AOT | Work, interpreted | Work, AOT | Work speed-up |
|---|---|---|---|---|---|
| `cpu_work` (2000 rounds) | 0.276 | 0.260 | 4.165 | 0.189 | 22× |
| QuickJS (`js_n` 2e6) | 0.585 | 0.353 | 16.468 | 1.000 | 16× |
| CPython (`py_n` 1e6) | 3.569 | 1.162 | 36.281 | 2.034 | 18× |

What it means for ADR 0009 (#123):
- **AOT runs these arithmetic loops 16–22× faster** (end to end, start included: 10–13×), and
  starts CPython 3× faster (3.6 s → 1.2 s), likely because CPython's own startup then runs
  native. One loop per runtime: other workloads will differ.
- **The compile is the price, and it is large on the Pi.** A first run of an uncached CPython
  would wait 12 minutes and 3.1 GiB before starting; QuickJS, 3 minutes. Saving 2.4 s a start,
  CPython's compile pays for itself after about 300 starts; QuickJS's (0.23 s a start) after
  about 840, sooner when the runs do real work. Erika's decision (#123): blessed runtimes such
  as CPython and QuickJS are compiled ahead, like the kernels, and AOT by default; other wasm
  is AOT only with `--aot`.
- **Memory:** 3.1 GiB for one compile is half the runner service's `MemoryMax=6G` and 40% of
  the Pi's RAM: compiles need a limit and a queue of their own.
- **AOT ran in the guest RAM sized for the interpreter** (726 MiB for CPython; the script sets
  both modes to it). QEMU's peak RSS was lower under AOT: 142 against 320 MiB for CPython, 56
  against 78 MiB for QuickJS (medians of the work runs).

## M3.6: Firecracker beside QEMU (#241)

No bench of its own: three of the benches above measure Firecracker in the same rounds as
QEMU, on one commit, where the host can run it (arm64 Linux with KVM, `unikernel/build.sh fc
fcaot`). Each result says whether it did, or why not.

| What | Bench | In the result |
|---|---|---|
| cold start end to end, against cold and pooled QEMU; the monitor's peak RSS | `m2_coldstart.py` | `cli.fc` and `cli_thp_off.fc` beside `cold` and `pooled`; `cli_firecracker` |
| CPU-bound work | `m2_cpu.py` | `results.fc_product`, `overhead.fc_product` against the product kernel under QEMU; `firecracker` |
| limits (timeout, CPU, output, memory), interpreted and `--aot` | `m3_limits.py` | `results_firecracker` beside `results` |

The Firecracker subject is `wasmbox run --monitor firecracker`, as a user gets it: the
pinned binary, its jail, WasmBox's seccomp filter for it. In the CLI's JSON the fields named
for QEMU (`qemu_cpu_ms`, `qemu_peak_rss_kib`) are the monitor's, Firecracker's here. CI's
artifact drops the binary's exec bit; a bench sets it back only where the file's SHA-256 is
the one the build recorded beside it.

### Results on the Pi (manual run 51733577644, main at `d17c04c`)

Files `*-d17c04c5195f.json`, all from one run: the Pi 4 under KVM, CPU at 1.8 GHz before and
after each bench. Medians, middle half in brackets.

**Cold start, end to end** (`m2-coldstart-20261225T074428Z-d17c04c5195f.json`, `cli`:
`wasmbox run hello.wasm` from the shell's spawn to the CLI's exit, 15 rounds, the three taking
turns, `--thp host`, QEMU under its allowlist, Firecracker in its jail under its filter):

| | Whole run | Monitor's part | Monitor's peak RSS |
|---|---|---|---|
| QEMU, cold | 462 ms [459–465] | 282 ms (spawn to reaped) | 68.9 MiB |
| QEMU, pooled | 277 ms [273–279] | 97 ms (`cont` to reaped) | not measured per run |
| Firecracker, cold | **262 ms** [257–263] | 82 ms (spawn to reaped) | **11.2 MiB** |

- A cold Firecracker run ends 15 ms before a pooled QEMU run and 200 ms before a cold one.
  With `--thp off` the order is the same: 261 ms, against 283 pooled and 471 cold.
- The first 169 ms of each are the CLI itself (Python starts by 68 ms, its imports end at
  160, arguments parsed at 169), the same for all three. Under Firecracker the monitor and
  guest are now a third of a hello run.
- The pool's standing cost, which a cold run doesn't have: each paused slot holds 27.2 MiB of
  anonymous memory (35.4 MiB PSS) while it waits, and refilling a slot takes 267 ms after
  each run.
- Peak RSS is `ru_maxrss` of the monitor's process: with `--thp off` QEMU's is 46.4 MiB and
  Firecracker's unchanged. A pooled run's peak isn't in this result per run.

**CPU-bound work** (`m2-cpu-20261225T074220Z-d17c04c5195f.json`, `cpu_work` 2000 rounds, 5
runs): 4.201 s of work under Firecracker against 4.192 s under QEMU (+0.2%, inside the
runs' spread). The guest's code is the same and both use KVM, so none was expected. The
start it is net of: 0.091 s against 0.292 s.

**Limits** (`m3-limits-20261225T080159Z-d17c04c5195f.json`, 20 runs each):

| | QEMU, interpreted | QEMU, `--aot` | Firecracker, interpreted | Firecracker, `--aot` |
|---|---|---|---|---|
| past a 2 s timeout | 13 ms (max 15) | 13 ms (max 16) | 8.5 ms (max 11) | 8 ms (max 11) |
| past a 1500 ms CPU limit | 33 ms (max 39) | 32 ms (max 49) | 25 ms (max 27) | 26 ms (max 28) |
| a run stopped at 64 KiB of output | 0.306 s | 0.307 s | 0.086 s | 0.089 s |
| pages reached under a 4 MiB limit | 64 of 64 | 64 of 64 | 64 of 64 | 64 of 64 |

Every limit holds under Firecracker inside #181's 100 ms bound, a little tighter than under
QEMU; the output cap delivers the same 65408 bytes.

Not measured here: AOT's speed under Firecracker (`aot.py` runs QEMU only; the guest code
is the same, as for `cpu_work`), and memory per limit (`m2_mem.py`, QEMU only).

### The CLI's imports after #230 (manual run 51831569394, main at `6e255d0`)

Files `*-6e255d08159b.json`, the same Pi, the evening of the same day. One thing is read
from them: the `imported` mark of `m2-coldstart`'s `cli` section, net of Python's own
start, which is what the CLI's imports cost.

| Run | Imports end, after Python's start | Cold QEMU, whole run | Pooled | Cold Firecracker |
|---|---|---|---|---|
| 19 December | 81.0 ms | 455.3 ms | 263.4 ms | |
| 23 and 24 December | 103.0 ms | 461.7 ms | 284.2 ms | |
| 25 December, morning (`d17c04c`) | 92.7 ms | 462 ms | 277 ms | 262 ms |
| 25 December, evening (`6e255d0`) | 84.3 ms | 451.6 ms [447–457] | 269.1 ms [266–273] | 254.4 ms [253–257] |

- Of the 22 ms the imports had grown by, 19 are back: the AOT module's jail and `ctypes`
  (#230's first change) and `hashlib` (its second) load when first used, not with the CLI.
- The 3 ms left were not looked for; the CLI has also gained code since 19 December (the
  Firecracker path).
- The whole run follows: each monitor ends 8 ms sooner than in the morning. The 19
  December figures were taken with huge pages off and before QEMU's allowlist, so that
  row's whole-run times are not this table's like for like.

## M2: baselines (#45)

`bench/m2_baselines.py` compares WasmBox (cold, and pooled) with WAMR's iwasm, and with wasmtime
natively, in a rootless Podman container, under gVisor and in a Firecracker microVM, on one host,
taking turns, on three workloads: hello (cold start), `cpu_work` (throughput, net of the start)
and `mem_touch` (what 64 MiB in use costs). Each run gets its own cgroup; its `memory.peak` is
the run's memory, whatever processes the subject spreads over (Podman's conmon and container,
gVisor's sandbox, Firecracker, QEMU). Its METHOD, in the result, says exactly what each number is.

It runs outside CI, on the Pi, from Erika's account (`design/erika.md` 6e): inside the runner's
sandbox a container can't mount its own `/proc`. It takes CI's `unikernel` artifact of a green
`main` run, so WasmBox, iwasm and wasmtime are exactly what CI measures; gVisor, Firecracker and
its guest kernel come pinned from `unikernel/pins.sh`. A baseline that can't run on the host is
recorded under `unavailable`, with its error.

`m2-baselines-20261218T164401Z-2101ddc1eca9.json`: the Pi 4 under KVM, CI run 50325229136's
artifact (commit 2101ddc), CPU at 1.8 GHz before and after (`ondemand`); medians of 10 rounds after 2 warm-up
rounds, middle half in brackets. All seven subjects ran (gVisor rootless, with an AppArmor profile
allowing `runsc` user namespaces). Times are from the spawn; memory is the run's cgroup peak:

| Subject | hello: result line | hello: exit | hello: memory | `cpu_work` 1000 rounds | 64 MiB in use costs | On disk |
|---|---|---|---|---|---|---|
| `wasmbox-cold` | 469 ms [468–471] | 473 ms | 57.4 MiB [57.2–57.4] | 2072 ms | +52.1 MiB | 31.7 MiB |
| `wasmbox-pooled` | **346 ms** [341–347] | 350 ms | 57.8 MiB [57.7–57.9] | 2070 ms | +54.0 MiB | 31.7 MiB |
| `iwasm` (no isolation; `-Os`, see #94) | 34 ms [33–38] | 36 ms | 0.8 MiB [0.8–0.8] | 2838 ms | +64.2 MiB | 0.3 MiB |
| `wasmtime` (no isolation) | 83 ms [81–88] | 91 ms | 5.2 MiB [5.2–5.3] | 94 ms | +68.5 MiB | 64.8 MiB |
| `wasmtime-podman` | 449 ms [435–457] | 707 ms | 19.6 MiB [19.3–19.9] | 85 ms | +65.4 MiB | 67.9 MiB |
| `wasmtime-gvisor` | 545 ms [538–549] | 581 ms | 18.8 MiB [18.7–19.1] | 92 ms | +69.7 MiB | 214.5 MiB |
| `wasmtime-firecracker` | 551 ms [549–561] | 579 ms | 56.6 MiB [56.5–56.7] | 82 ms | +67.9 MiB | 120.7 MiB |

- **Start:** through the CLI, a pooled WasmBox run reaches its result 100 ms before rootless
  Podman, and 200 ms before gVisor and Firecracker. Cold, it is between Podman and those two.
  Podman's run ends 260 ms after its result (the container's teardown); the others' within
  40 ms. Of WasmBox's 346 ms, about 225 are likely the CLI's own: that is #83's measurement
  (pooled, after #86, at a lower CPU clock), not this run's.
- **Memory:** a WasmBox run holds as much as a Firecracker microVM (57 MiB; for a pooled run, 48
  of them are the slot's QEMU and guest), three times a container or gVisor (19–20 MiB). 64 MiB
  in use costs the others 64–70 MiB; WasmBox less (52–54 MiB): QEMU's transparent huge pages,
  see #95.
- **Firecracker on the Pi's GICv2:** it booted and ran every round. The JSON's `gic` is the
  host's (GICv2 only, so Firecracker can't have created a GICv3), not read from Firecracker.
- **Compute:** on `cpu_work`, WasmBox takes 2.07 s where wasmtime takes 82–94 ms, isolated or
  not: about 22–25 times slower. WAMR's interpreter, not the isolation, is the cost. iwasm's 2.84 s against WasmBox's 2.07 s was its build: CMake's
  `MinSizeRel` compiled it at `-Os`, where Unikraft compiles the same WAMR at `-O2` (#94).
  At `-O2`, iwasm on Linux runs `cpu_work` within about 1% of WasmBox.
- **Spread:** only the result line and memory are shown with quartiles here; the JSON has them
  for every time and memory number.
- **Size:** WasmBox's kernel, QEMU and CLI take 31.7 MiB; wasmtime alone 64.8 MiB. These are not
  like for like (METHOD).
- The JSON's METHOD says Firecracker's `t_done` is fc-init's exit line: that sentence was
  already wrong when #88 merged. The code that ran times every subject's own result line and requires fc-init's
  `exit 0` besides; the script's METHOD now says so.

## Attack surface (M3, #186)

`bench/m3_surface.py` measures what WasmBox leaves of the host in reach of a guest; the
method is `design/threat-model.md` section 9. It is not a benchmark of speed and it runs
only by hand, on the Pi.

```
bench/m3_surface.py [--allow-tcg] [--out FILE]
bench/m3_surface_fc.py [--out FILE]
```

`m3_surface_fc.py` (#239) is the same trace for `wasmbox run --monitor firecracker`: the
common and the rare workloads, cold and interpreted, read with `m3_surface.py`'s parser.
It adds `against_qemus_list` (the calls and `ioctl` requests Firecracker made with the
guest running that ADR 0010's list lacks, and the list's that it never made). KVM only.
Both scripts now record `opened_before_guest`: the files the monitor opened before any
guest code, which is what its jail must allow. The host's time zone file is recorded as
`/usr/share/zoneinfo/*`.

Since #242 it also records the filter in force (per thread kind, from the build's `seccomp.json`), Firecracker's device set for WasmBox's configuration (`devices`: read from its source at the pinned version, not measured, since Firecracker has no monitor to ask without its API), and, from one more untraced run of each common workload with Firecracker's own metrics file, the exits its vCPU thread handled and each device's activity (`results.metrics`). The metrics file is added by a wrapper the script writes; the product never passes it.

First run on the Pi (2026-12-24, `m3-surface-fc-20261224T211707Z-bf7c0865bcd3.json`, 6 common
and 11 rare workloads): with the guest running, Firecracker made 19 distinct system calls
and two `ioctl` requests (`KVM_RUN`, `TIOCGWINSZ`); 36 calls before. It opened 26 distinct
files before any guest code, none under `/usr`. Nothing was refused by a filter.

Second run on the Pi (2026-12-25, `m3-surface-fc-20261225T174404Z-31aec2a41ed2.json`, main at
`31aec2a`), now under WasmBox's own filter for Firecracker (#260) and with the metrics:

- **System calls:** the same sets as the first run: 36 before the first `KVM_RUN`, 19 with
  the guest running, 42 in all, two `ioctl` requests with the guest running, nothing
  refused, every workload ending as it should. Two of the 19 are Firecracker installing
  its main thread's filter just after it resumes the guest; the other 17 are in the
  filter's 25, and eight of the 25 were not made with the guest running (four of them at
  no time: `fsync`, `mremap`, `restart_syscall`, `sched_yield`).
- **Exits Firecracker's vCPU thread handled** (MMIO reads + writes), one untraced run each:
  hello 465 + 472, compute 298 + 296, grant_write 327 + 316, trap 489 + 496; the flood
  stopped at its output cap 341 + 319. The CPU-limit run, which the launcher kills, left
  one flush with nothing in it.
- **Devices' activity in those runs:** the serial port 112 to 219 writes, the input disk 19
  to 69 reads, the output disk 4 to 65 writes, 25 to 84 interrupts raised. Only the two
  disks, the serial port, the interrupts and the vCPU have counters that moved.
- **Against QEMU** (`m3-surface-20261222T201138Z`: 410 to 610 MMIO exits to QEMU a run, by
  KVM's counters): not fewer under Firecracker. On the three workloads both files have
  it is more each time: hello 937 against 610, compute 594 against 420, the flood 660
  against 556. The counters and the days differ. `design/threat-model.md` section 9 has the table.

- **`results.cold`, `results.pooled`** (each `interp` and `aot`): QEMU's system calls over
  six workloads under `strace -f`: `before_guest` and `guest_running` (split at each QEMU's
  first `KVM_RUN`; under TCG everything is in `before_guest`), `ioctl_requests`, `refused`
  (EPERM, EACCES, ENOSYS: the filters), and the number of QEMU processes seen. The pooled
  runs go through a pool of one slot started with `--cgroup none`.
- **`results.devices`:** the machine's devices and the emulated regions of guest memory
  (`i/o` and `romd` in QEMU's flat view), from QEMU over QMP, before any guest code.
- **`results.kvm_exits`** (KVM): per workload (three that end by themselves), KVM's
  counters for the VM and its vCPU after the guest shut down, the guest's status checked.
  An error in this part or in `devices` is recorded, not fatal. Under TCG the flow runs and
  the counters are empty.
- **`policy`:** the two seccomp denylists as the code has them.

It takes about a minute. Under TCG the sets are TCG's (no `KVM_RUN`, no KVM `ioctl`s, more
threads' worth of `futex`): for trying the script, not for the table.

Results: `bench/results/m3-surface-20261222T201138Z-c74f70a12a62.json` (Pi, KVM). On a host hardened like
the Pi (`kernel.yama.ptrace_scope = 2`) `strace` can't trace as an ordinary user: the scope
is lowered to 1 for the run and restored (`design/erika.md` 6h). Running the script as root
instead would measure a QEMU that isn't the product's.

**The rare paths (#212).** `bench/results/m3-surface-20261223T044356Z-7ba82a932d61.json`
(Pi, KVM; the script at 657f59cb, on the kernels of commit 7ba82a9). Eleven more runs, cold
and pooled, interpreted and AOT: a timeout's kill, an idle guest, a non-zero exit, deep
recursion, a refused module (interpreted only), the memory limit, a heap exhausted, 256 MiB
of memory, 24 MiB of output, 1 MiB of stdin, a grant over its cap. Each run's exit code,
output size and grant error are in the file.

- With the guest running they add six calls to the common workloads' sets: `pwritev` (32
  times in every mode, the large output), `clone`, `rseq` and `set_robust_list` (once: QEMU
  starts a worker thread mid-run), and `clock_nanosleep` and `madvise`, which the common
  workloads showed the day before and not this time.
- The union over both days and all modes is **33 calls** while the guest runs.
- No `ioctl` request that the common workloads had not made.
- The common sets themselves moved between the two days (cold interpreted 24, then 22): one
  trace is not a list. An allowlist is the union, plus what QEMU's code says it can need.

That file does not split `ioctl` requests or other arguments by phase; the script does
since (`arguments`).

**The arguments (#212).** `bench/results/m3-surface-20261223T052107Z-7ba82a932d61.json` (Pi,
KVM, the same kernels; the script at 84c5d55b). The same runs again, with the values an
allowlist would test, from each QEMU's first `KVM_RUN` on:

| Call | Values seen with the guest running |
|---|---|
| `ioctl` | 11 requests: `KVM_RUN`, `KVM_GET_ONE_REG`, `KVM_SET_ONE_REG`, `KVM_IRQ_LINE`, `KVM_IOEVENTFD`, `KVM_GET_MP_STATE`, `KVM_SET_MP_STATE`, two KVM requests strace does not name (0xae 0x9f and 0xa0, the vCPU events), and `TCGETS`, `TCSETS` on the console |
| `mmap` | `PROT_NONE` or `PROT_READ\|PROT_WRITE`, private and anonymous only |
| `mprotect` | `PROT_NONE`, `PROT_READ\|PROT_WRITE` |
| `clone` | one set of flags, a thread's |
| `tgkill` | QEMU itself, always |
| `madvise` | `MADV_DONTNEED` |
| `fcntl` | `F_SETFL`, `F_OFD_SETLK` |
| `openat` | the run's own output disk, read-only |
| `unlinkat` | the slot's own QMP socket (pooled; Landlock refuses it) |
| `eventfd2` | one set of flags |
| `futex` | wait and wake, five forms |

Nothing executable is mapped once the guest runs, no file is mapped at all, and of the 27
`ioctl` requests of QEMU's life 11 remain. This run adds a 34th call to the union,
`munmap` (pooled, AOT, the rare paths): three runs, and each showed a call the others had
not.

**Under the allowlist (#212, ADR 0010).** `bench/results/m3-surface-20261223T214341Z-365101d5c7e3.json`
(Pi, KVM, main at `365101d`, `policy.qemu_filter` is `["on"]`): the same runs with QEMU's
allowlist on, traced from the first `KVM_RUN`.

- Every run ended as it should. A call outside the list kills QEMU and the run is a
  host error, so none was made, rare paths included.
- With the guest running: 21 or 22 calls cold, 27 pooled; 31 or 32 on the rare paths. 32
  distinct calls in all, each of them one of the list's 49 names. No new call and no new
  `ioctl` request against the list. (`readv`, seen once cold on the earlier run, did not
  show this time.)
- 17 of the list's names were not used by any of these runs: `brk`, `clock_gettime`,
  `clock_nanosleep`, `clone3`, `fstat`, `fsync`, `getrandom`, `gettid`, `lseek`,
  `nanosleep`, `newfstatat`, `preadv2`, `pwritev2`, `readv`, `restart_syscall`,
  `sched_yield`, `sigaltstack`.
- Devices: 46, as before. Emulated regions: 46, one fewer than the 47 of the earlier runs:
  `highmem=off` (ADR 0011) leaves one `gpex_mmio_window` region where there were two.
- VM exits per run: 716 to 954, as before (720 to 950).

