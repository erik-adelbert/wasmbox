# ADR 0013: Firecracker as the monitor on KVM hosts

- Status: accepted (Erika, 2026-12-24: "adr 13: ok")
- Date: 2026-12-24
- Deciders: Erika
- Issue: #237 (milestone M3.6)
- Evidence: the spike of ADR 0011, decision 3
  (`bench/results/fc-spike-20261224T032225Z-270d37da5544.json`, the Pi, KVM, five runs);
  Firecracker v1.19.0's documents and default filter, read at that tag (`docs/jailer.md`,
  `docs/seccomp.md`, `docs/snapshotting/snapshot-support.md`,
  `docs/api_requests/patch-block.md`, `resources/seccomp/aarch64-unknown-linux-musl.json`);
  ADR 0007, 0010 and 0012. Nothing here is measured beyond the spike.

## Context

The spike showed the product's code boots and finishes a run under Firecracker on the Pi,
behind a serial port, a clock and the virtio devices configured, where QEMU's `virt` board
has 46 devices. Erika made it a milestone. This ADR says how it ships; each decision names
the issue that will test it.

What the spike did not cover: limits, AOT, the pool, containment, the suites, and any
measurement by the bench's method.

Three facts from reading Firecracker shape the design:

- **Its own filter is not narrower than ours.** The default filter for arm64 allows 59
  system calls across its threads, by argument for many. It is in force before guest code
  runs, like our list. But it allows things our list of 47 kills: `socket` and `connect`
  (Unix), `sendto`, `tkill`, `memfd_create`, `io_uring_setup`, `prctl`, `seccomp`,
  `mremap`. They serve features the product does not use (the API server, vsock, the
  asynchronous block engine).
- **Its jailer needs root.** It makes a directory tree and device nodes, enters a mount
  namespace with `pivot_root`, joins cgroups, and drops to a uid and gid. That is tier 2
  as others built it, and ADR 0012 sent the tier 2 question here.
- **Our way of adding a filter late does not carry over.** ADR 0010's library is preloaded
  into a dynamically linked QEMU. Firecracker's release binary is built for the musl
  target, which links statically: nothing can be preloaded. (To confirm on the binary
  itself in #239.) Firecracker takes a replacement filter on its command line instead
  (`--seccomp-filter`), installed by itself at the same point.

## Decisions proposed

**1. Which monitor, where.** A new option, `--monitor auto|firecracker|qemu`, default
`auto`, and the same key in the policy file.

- `auto` picks Firecracker when all of these hold: Linux on arm64, `/dev/kvm` usable, the
  pinned Firecracker binary present in the work directory, the `fc` kernel built.
  Otherwise QEMU, as today.
- `firecracker` fails with a host error, saying which condition is missing, rather than
  fall back.
- `qemu` is today's path unchanged, on any host.
- The result's JSON names the monitor on every run, and a fallback under `auto` says why.
- Until #240's suites pass on the Pi, the default stays `qemu` and Firecracker is opt-in.
  The default changes in its own PR, once.
  **Decided (Erika, 2026-12-25, "default: auto"):** the suites pass on the Pi (#240), so
  the default becomes `auto`.

**2. Two kernel images.** Unikraft chooses its platform code at build time, and the
Firecracker image is linked 2 MiB higher. So: `out/product` for QEMU as today, `out/fc`
for Firecracker, and the same for the AOT kernel. One application, one set of WAMR patches,
one defconfig with the platform lines added per variant.

**3. The spike's three changes.**

- *The link address* becomes a patch file in `unikernel/patches/`, applied to the
  Firecracker variants only, with the build's existing check that the image is linked
  where Firecracker loads it.
- *The region-trimming fix* becomes a patch file too. It is a real Unikraft bug that only
  Firecracker's layout reaches. Applied to the Firecracker variants only for now: the QEMU
  kernels are measured and blessed as they are, and changing them is a separate decision.
  Reporting it upstream is Erika's to do or to delegate.
- *The console* is not a build change: the launcher puts `console=` on the command line.

**4. How it is started.** As in the spike: `firecracker --no-api --config-file`, one
process per run, no API socket. Without the API server, its thread and its filter's
socket rules have no use. The input disk read-only, the output disk read-write, the guest's
memory from the same sizing as today. A run ends when the guest powers off and Firecracker
exits; `--timeout` and `--cpu-ms` kill it from outside as they kill QEMU (#240 tests both).

**5. Containment, without root (#239).** No weaker than QEMU's today, by the same means
where they carry over:

- our Landlock jail around Firecracker, with a shorter list than QEMU's: a static binary
  needs no `/usr` and may need no `/etc`. What it reads from `/sys` and `/proc` is to be
  measured. This may close part of what ADR 0012 left open (reading `/etc` and `/usr`).
- our pre-exec seccomp filter (ADR 0007's), stacked under Firecracker's;
- Firecracker's own filter always on (`--no-seccomp` never passed);
- a replacement filter of ours (`--seccomp-filter`) if #239's measurement shows the
  default allows calls a run never makes. The aim is a list no wider than ADR 0010's. It
  is drawn the same way: traces on the Pi, rare paths included, then tested by kernel-level
  probes.
- the per-run cgroup and the core-dump rule (#244) as today.

**6. The jailer: measured, not adopted yet.** #239 also reports what the jailer would add
over decision 5 (a uid, `pivot_root`, namespaces) and exactly what it needs from root on
the Pi. Whether WasmBox gains a root-installed mode is then a decision of its own, with
that report. Until then WasmBox still installs and runs without root.

**7. The pool: cold first.** A pooled QEMU slot goes from "go" to exit in about 90 to 97 ms
on the Pi (`bench/README.md`); the spike's cold Firecracker took about 70 ms from start to exit. If #241's
measurement confirms that order, a Firecracker pool buys little.

- Firecracker runs are cold. `--pool` keeps meaning a QEMU pool, and a run that names a
  pool uses QEMU, with the result saying so.
- After #241: drop the pool on KVM hosts, keep it as it is, or rebuild it on Firecracker
  (it can pause a VM, swap a drive's backing file after boot, and snapshot on arm64 with
  GICv2; none of it tried). Proposed to Erika with the numbers.

**8. Pinning.** The version and SHA-256 are already in `unikernel/pins.sh` (v1.19.0, for
the baselines). A build step fetches the release, checks it, and puts the binary beside
the kernels in the work directory, recorded in `versions.txt`. The CLI runs that file by
path and never one from `PATH`. It is trusted as the kernels are: the work directory is
WasmBox's own state (G3). No download at run time.

## What stays as it is

- QEMU everywhere without KVM: emulation (the tests in the sandbox), macOS, the Docker
  fallback. So ADR 0010's list and every QEMU test stay.
- The guest: the same application, WAMR, input and output disk formats, result JSON.
- x86 hosts: out of scope, as before.

## Alternatives not taken

- **Firecracker only.** It has no emulation: the development sandbox and macOS could run
  nothing.
- **One kernel for both.** Needs a position-independent image and both platforms' code in
  one build; Unikraft does neither today.
- **The jailer from the start.** It makes root a condition of installing WasmBox before
  anything is measured (decision 6).
- **Firecracker's API server and a long-lived process per slot** from the start: it is the
  pool question (decision 7), taken with numbers.

## Not known

- What the binary opens at start (#239). (That it is static is confirmed: the pinned
  release's binary has no interpreter and needs no library.)
- Whether every limit ends a Firecracker run with the status the product promises (#240).
- AOT under Firecracker: the AOT kernel for this layout has not been built (#240).
- Cold start and memory by the bench's method (#241). The spike's figures are sizes.
- What Unikraft's Firecracker platform code does on hosts with GICv3: only the Pi's GICv2
  was run.

## Consequences

- Two more kernel images to build, pin and test; the Pi's job roughly doubles for the
  suites that run under both monitors.
- The guest faces a handful of devices on KVM hosts, not 46.
- Two boundary processes to reason about in the threat model, each with its own filter.
- Erika's part: accept or edit this ADR; sign the `harness` PRs (tests under
  `tests/security/`, the workflow's new jobs); start the bench by hand for #241; one traced
  session on the Pi for #239.
