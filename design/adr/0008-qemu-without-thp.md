# ADR 0008: QEMU without transparent huge pages by default

- Status: accepted (Erika, 2026-12-19: "make thp off by default where it applies";
  implemented in #105's follow-up PR)
- Date: 2026-12-19
- Deciders: Erika
- Evidence: #95 (`bench/results/m2-mem-20261219T013352Z-4f10db5c9e3d.json`), #105
  (`bench/results/m2-coldstart-20261219T034749Z-c00fba83bfa6.json`,
  `bench/results/m2-cpu-20261219T034611Z-c00fba83bfa6.json`), all on the Pi under KVM;
  `bench/README.md`, sections #95 and #105.

## Context

QEMU asks the kernel for transparent huge pages (THP) on guest RAM (`madvise`), and Ubuntu's
default (`enabled = madvise`) grants them. A WasmBox guest touches its RAM sparsely: the boot,
WAMR's heap, the module's linear memory. With THP, each first touch can back a whole 2 MiB
page. #95 found this was why 64 MiB in use cost only 52–54 MiB: the module's memory landed in
pages the boot had already backed. It also found that THP made each small VM about 23 MiB
larger.

WasmBox exists to run many small, untrusted modules on one host, each in its own VM. The pool
(ADR 0006) also keeps paused VMs waiting. Memory per VM sets how many can run at once.

#107 added `wasmbox run --thp off` and `wasmbox pool --thp off`: `prctl(PR_SET_THP_DISABLE)` in
QEMU's pre-exec, inherited across exec. The pool matches the setting as it does the accelerator,
and every result records `thp`. The default is still `host`.

## Measurements (the Pi 4, KVM, medians)

| | THP host | THP off | change |
|---|---|---|---|
| cold run, QEMU's peak RSS | 69.1 MiB | 46.4 MiB | −22.6 MiB (−33%) |
| pooled run, QEMU's peak RSS | 69.2 MiB | 45.9 MiB | −23.4 MiB (−34%) |
| paused slot, anonymous memory | 27.2 MiB | 21.7 MiB | −5.5 MiB (−20%) |
| cold `wasmbox run`, end to end | 429.6 ms | 455.3 ms | +25.7 ms (+6%) |
| pooled `wasmbox run`, end to end | 257.3 ms | 263.4 ms | +6.1 ms (+2.4%) |
| refill, 2 slots | 265 ms | 270 ms | +5 ms |
| `cpu_work`, 2000 rounds | 4.165 s | 4.189 s | +0.6% (inside the runs' 3–5% spread) |

About 14 ms of the cold run's 25.7 ms is how #107 sets the flag, not THP: the CLI loads `ctypes`
(+6.7 ms), and its `preexec_fn` rules out Python's fast spawn path (+7.2 ms). About 10 ms
falls while QEMU runs, and the two sides' ranges overlap there; pooled, 6–8 ms from the go,
also overlapping. One run, host side first (bench/README.md #105, caveats).

## Decision

1. **Off by default where it applies:** host QEMU on Linux. Elsewhere (the container fallback,
   or no `prctl`) the default resolves to `host`. Every result's `thp` reports the resolved
   value. An explicit `--thp off` that can't apply stays an error; `--thp host` stays
   available.
2. **The flag set in the CLI's own process before the spawn**, which QEMU inherits, instead
   of in a `preexec_fn`: cold runs keep Python's fast spawn path and lose about 7 ms of the
   measured cost. The pool keeps it in the slot pre-exec it already has (cgroup, PDEATHSIG,
   core limit). The `ctypes` load (about 7 ms cold) remains; it is re-measured with the change.
3. **Matching without version skew:** a run that doesn't ask for a THP setting takes a slot
   whatever the pool runs (the result reports the pool's). Only an explicit `--thp` must
   match. So a pool started before the change (THP host) and a CLI after it still pair up.
   The other way round, only a CLI from before #107 (no `thp` in its take) is served by any
   pool: a #107-era CLI always sends `host`, so against a new default pool its runs go cold.

- **Why:** a third less memory per running VM and a fifth less per paused slot, for about 6 ms
  (2%) on the product path (pooled). Density is what the sandbox needs.
- **Security:** neutral for isolation. The flag changes how the host backs guest RAM, not what
  the guest can reach; QEMU's seccomp filter (`-sandbox on`) is unchanged. If the prctl
  fails, a pool's slot child exits (127) as for PDEATHSIG; the CLI checks the call's result in
  its own process and fails the run with a host error.

## Consequences

- **Tests that assume `host` is the default invert:** `test_pool`'s "a default pool's slot
  QEMUs keep the host's THP", "THP off against a default pool: cold", and the THP-off pool's
  run without `--thp` (pooled after decision 3, not cold). They become: default slots and a
  default cold QEMU off THP, `--thp host` on it, and an explicit mismatch cold.
- **Benches:** `cli`/`cli_thp_off` and `product`/`product_thp_off` pass `--thp` explicitly
  and don't drift. `m2_coldstart`'s variants run QEMU directly and keep the host's THP: their
  `base` will no longer be "the product run as wasmbox launches it" on memory, which METHOD
  must say.
- **Published numbers:** results before the change were THP host (or predate the option).
  #45's WasmBox memory (57 MiB per hello run) is a cgroup peak, not QEMU's RSS; how much it
  falls is to be measured, not assumed from the RSS ratio.

## Alternatives

- **THP off only for paused slots**, host for cold runs: keeps cold latency, but a running
  pooled VM is where most memory is (69 against 46 MiB), so it gives up most of the saving.
- **Leave it to the host's administrator** (`transparent_hugepage/enabled = never`): works for
  the whole machine, including processes that benefit from THP; a product default shouldn't
  need it.
- **`khugepaged/max_ptes_none` tuning:** limits only khugepaged's collapses, not huge pages at
  fault time, which is what #95 counted.
- **Smaller guest RAM:** THP's cost is in the 2 MiB pages behind what the guest touches, not
  in the RAM it is given; less RAM doesn't change what the boot touches.
- **Explicit huge pages** (hugetlbfs, `-mem-path`): worse for sparse guests.
