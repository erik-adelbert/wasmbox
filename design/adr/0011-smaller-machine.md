# ADR 0011: a smaller machine for the guest

- Status: accepted (Erika, 2026-12-23: "adr 11: ok")
- Date: 2026-12-23
- Deciders: Erika
- Issue: #213 (milestone M3.5)
- Evidence: `bench/results/m3-surface-20261222T201138Z-c74f70a12a62.json` (the Pi, KVM, QEMU
  8.2.2); two measurements in the development sandbox (QEMU 10.0.13, emulation), below.

## Context

QEMU's `virt` machine puts 46 devices and 47 emulated regions in the guest's reach. The
product uses two virtio disks, a serial port, the interrupt controller, the timer and PSCI.
Every region is a way into QEMU's code for a guest that has escaped WAMR, whether or not the
guest's own kernel has a driver for it: hostile code at the guest's kernel level can read
and write any address.

## What a run touches

A boot and a `hello` run on the product kernel, with QEMU logging every access to an
emulated region (emulation, so the interrupt controller is QEMU's too):

| Region | Reads | Writes | Used by the product |
|---|---|---|---|
| `gic_dist`, `gic_cpu` | 47 | 215 | yes (in the kernel under KVM, not in QEMU) |
| `pl011` (serial) | 203 | 206 | yes |
| `virtio-mmio`, all 32 slots | 151 | 39 | 2 slots; the other 30 are read once each, to probe |
| `pl031` (clock) | 2 | 1 | read at boot |
| `fw_cfg` (3 regions) | 0 | 0 | no |
| `gicv2m` | 0 | 0 | no |
| PCIe host bridge (config space, two MMIO windows, I/O window) | 0 | 0 | no |
| `pl061` (GPIO, the power button) | 0 | 0 | no |

So four kinds of device are never touched, and 30 of 32 virtio slots hold no device. The two
flash banks are a fifth: reading them is reading memory, a write goes to QEMU's flash code,
and the run wrote none.

## What `virt` lets us remove

Counted with the product's machine options and no disk:

| Machine options | Devices | Emulated regions |
|---|---|---|
| `virt` (today) | 44 | 45 |
| `virt,acpi=off` | 44 | 45 |
| `virt,highmem=off` | 44 | 44 |
| `virt,acpi=off,highmem=off,ras=off` | 44 | 44 |

(Against the Pi's 46 devices and 47 regions: the devices here are without the two disks, the
regions without the two flash banks.) One PCIe window goes with
`highmem=off`; nothing else. `virt` builds its flash, `fw_cfg`, PCIe bridge, GPIO, clock and
32 virtio slots unconditionally, and QEMU has no other machine type meant for KVM guests on
arm64.

## Options

**A. Keep `virt`, with `highmem=off`.** One region fewer. Record that stock QEMU offers no
smaller arm64 machine, and say in the threat model which regions are unused and what stands
behind each (an empty virtio slot answers a probe with zeros; the PCIe bridge has no device
behind it).

**B. Our own QEMU**, built from pinned source with a machine type that has only what the
product uses. Removes about 40 devices. It also ends "the host's packaged QEMU": we would
ship, pin and update a QEMU, and carry a patch across its releases. (Such a build could
install its own system-call allowlist, which would replace ADR 0010's preloaded library.)

**C. Firecracker as the monitor on KVM hosts.** Its machine is a serial port, a clock, and
one virtio slot per device configured; it runs under a system-call allowlist and a jailer
already. It would answer #212, #213 and #214 together. Costs: it has no emulation mode, so
nothing on that path can run in the sandbox or on hosted CI, only on the Pi; QEMU stays for
every test under emulation and for macOS, so there are two monitors to keep; the guest needs
Unikraft's Firecracker platform; the pool (paused QEMUs driven over QMP) has to be redone on
Firecracker's API. The Pi already runs Firecracker for a baseline.

## Decision

Option A now, and a spike of option C before anything is built for it.

1. `highmem=off` on the product's command line, after the suites pass with it on the Pi.
   (Done in #213's first PR, for guests up to 3 GiB of RAM: the option leaves no room for
   more, so a larger guest keeps the high window. The Pi's suites pass with it under KVM (main at
   `157cbe3`). `unikernel/tests/test_run.py` checks the
   command line.)
2. The unused regions listed in the threat model, by name, as residual surface. (Done in
   the same PR: `design/threat-model.md`, "What was trimmed, and what stays".)
3. A spike, one or two days: does the product kernel boot and finish a run under Firecracker
   on the Pi, with the two disks and the console? Its result decides whether option C
   becomes a milestone of its own. ADR 0010's allowlist goes ahead meanwhile: it protects
   every QEMU run, which option C would not replace under emulation or on macOS.
   **Result (2026-12-24, run 51499469611 on the Pi, main at `270d37d`): yes.** The
   product's code, built for Firecracker (`unikernel/build.sh fc`), boots under Firecracker
   v1.19.0 with KVM on the Pi's GICv2, reads its input disk and initrd, runs `hello.wasm`,
   writes the output disk and powers off; five runs of five, each `exit 0` with the
   expected output (`bench/results/fc-spike-20261224T032225Z-270d37da5544.json`). From
   starting Firecracker to its exit: 66 to 73 ms (QEMU's `base` variant: about 253 ms);
   Firecracker's peak RSS 29 MiB (QEMU's: about 69 MiB). Five runs with a 1 ms clock, not
   the bench's method: sizes, not results to quote. Three changes were needed, all in the
   build of that variant: the link address (Firecracker loads 2 MiB above Unikraft's
   assumption), a `console=` argument (no serial device without it), and a one-line fix
   to Unikraft's memory-region trimming. Not covered by the spike: the pool (QMP today),
   the jail and the allowlist (Firecracker has its own jailer and filters), limits
   (`--timeout`, `--cpu-ms`), AOT, the full suites. **Decided by Erika,
   2026-12-24: option C becomes a milestone of its own, after M3.5** (M3.6, issues #237
   to #242; its design is ADR 0013, to be written).
4. Option B is not taken: a QEMU of our own is a larger trusted change than the devices it
   removes.

## Consequences

- #213's acceptance criterion "the chosen trim, with counts before and after" is met by one
  region. The measured answer is that `virt` cannot be trimmed from outside.
- The attack-surface table's device row stays about where it is until option C is decided.
