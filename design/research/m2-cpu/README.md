# M2 CPU limits: metering cost (#40, ADR 0005)

`metering-pi-kvm.json` comes from `bench/m2_cpu.py`, run under KVM on the Pi 4 (CI kvm job) by
draft PR #53. That draft was never merged: it carried two temporary hooks, one building a
kernel without metering into the bench artifact and one running the bench from `run-tests.sh`.
The commit it records is that PR's merge commit.

In that run, metering was compiled into the product kernel, and `nometer` was the same build
without it. ADR 0005 swaps the defaults: `product` has no metering, and the `fuel` kernel has
it. So `nometer` here is today's `product`, and `metered` / `metered_fuel` are today's `fuel`
kernel without and with a `--fuel` limit.

| Kernel | `cpu_work` 2000 rounds, work (median of 5) | Boot (0 rounds, median) |
|---|---|---|
| nometer | 4.214 s | 0.421 s |
| metered | 4.531 s (+7.5%) | 0.421 s |
| metered, `--fuel` 2^31-1 | 4.575 s (+8.6%) | 0.418 s |

Samples spread by about ±3% around their medians. Metering added 6% to 10% in every pairing.
`cpu_work` is dispatch-heavy (a sieve, a sort, small matrix products), so this is close to the
worst case. Code that spends its time in host calls pays less.

Exactness: `cpu_work.wasm 3` needs exactly 1,330,458 fuel on both builds of the metered kernel
(TCG, `unikernel/tests/test_run.py`).

From the merge of ADR 0005 on, the bench job runs `bench/m2_cpu.py` (product against fuel
kernel) on every push to main, and results go to `bench/results/`.
