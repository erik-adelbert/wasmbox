# ADR 0008: QEMU without transparent huge pages by default

- Status: proposed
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
| cold run, QEMU's peak RSS | 70.7 MiB | 47.5 MiB | −23.2 MiB (−33%) |
| paused slot, anonymous memory | 27.2 MiB | 21.7 MiB | −5.5 MiB (−20%) |
| cold `wasmbox run`, end to end | 429.6 ms | 455.3 ms | +25.7 ms (+6%) |
| pooled `wasmbox run`, end to end | 257.3 ms | 263.4 ms | +6.1 ms (+2.4%) |
| refill, 2 slots | 265 ms | 270 ms | +5 ms |
| `cpu_work`, 2000 rounds | 4.165 s | 4.189 s | +0.6% (noise) |

The time comes from faulting guest RAM in 4 KiB pages on first touch. Once the RAM is touched,
compute is unchanged.

## Decision (proposed)

The default for `wasmbox run` and `wasmbox pool` becomes `--thp off`. `--thp host` stays, for
hosts where latency matters more than density.

- **Why:** a third less memory per running VM and a fifth less per paused slot, for 6 ms (2%)
  on the product path (pooled) and 26 ms (6%) cold. Density is what the sandbox needs, and the
  pooled path barely pays.
- **Security:** neutral. The setting changes how the host backs guest RAM, not what the guest
  can reach. It is one more prctl in the pre-exec that already sets PDEATHSIG, the core limit
  and the cgroup. QEMU's seccomp filter (`-sandbox on`) is unchanged.
- **Where it can't apply:** the container QEMU fallback refuses `--thp off` (#107), so there
  the default stays `host`. Off Linux, `--thp off` is an error.

## Consequences

- From then on, memory numbers default to THP off: #45's baselines (WasmBox at 57 MiB per hello
  run) fall by about a third when re-measured. Results already published keep their `thp`
  field, or predate the option, which means `host`.
- Benches keep measuring both sides (`cli` and `cli_thp_off`, `product_thp_off`), with the
  roles swapped once the default changes.
- `test_pool` checks that a default pool's slots and a default cold run are off THP, and that
  `--thp host` keeps it on.

## Not decided here

- Explicit huge pages for guest RAM (hugetlbfs, `-mem-path`) would make memory per VM worse,
  not better, for sparse guests.
- Re-measuring on another host or kernel; the numbers above are from one run on the Pi.
