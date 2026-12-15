# Benchmarks

Results are JSON files in `bench/results/`, one per run, and each records:
`commit`, `machine` (model, CPU, RAM), `kernel`, `kvm` (true/false), toolchain versions, and the metrics.

Only numbers from KVM-backed hosts (the Pi runner) count. TCG numbers are marked `kvm: false`
and never compared with them.
