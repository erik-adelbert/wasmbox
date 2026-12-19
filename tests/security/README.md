# Security test corpus (protected)

Escape and abuse attempts that must **fail to escape**. Each test is a WASM module plus an
expected outcome (trap, denied, killed by limit), or, for guarantees of the guest kernel itself,
a native probe kernel:

- `wx/`: W^X in the guest (#24). `wxprobe.c` replaces the unikernel's `main.c` (`unikernel/build.sh
  wxprobe`); `test_wx.sh` boots each probe and checks that it was stopped for the right reason.
- `runio/`: run I/O and the memory limit (#38, #39, ADR 0004). `test_runio.py` boots the guest
  on crafted input disks, one per rule of `unikernel/io-format.md`: the guest must refuse each
  without running the module or writing the disk. It also checks that a module can't forge its
  result through its output, and that `--memory` holds for initial memory, with and without
  `memory.grow` (WAMR lays the two out differently). Raw wasm, built in the test.
- `limits/`: CPU limits (#40, ADR 0005). `test_cpu.py`: an infinite loop stops on `--fuel`
  (status fuel) and on `--cpu-ms` (cpu-limit), a random_get loop that barely uses fuel stops on
  `--cpu-ms`, and the wall clock stops a module when no other limit is set.
- `wasi/`: the WASI surface (#42, ADR 0007). `test_wasi.py`: every function outside the
  preview1 allowlist (WAMR's socket extension, `proc_raise`, `wasi_unstable`, other modules,
  non-function imports) is refused at load, preview1's socket calls fail on every fd, and there
  is no network stack, socket syscall or NIC. `test_grants.py`: directory grants (`--dir`):
  escapes from a grant (to `/dev`, into another grant, absolute), every write call on a
  read-only grant (the host directory unchanged), no grant means no fd 3, what the host
  refuses to grant, and crafted tree regions refused by the host's validator and the guest.
  Read-write grants (#62): a module stopped after writing (trap, fuel, CPU limit, output cap,
  timeout) leaves the host directory as it was; escapes from a `:rw` grant; hostile copy-out
  archives (names, types, links, repeats, order, limits, truncation) refused by the host's
  copy-back with the directory unchanged and nothing left beside it; a grant swapped for a
  symlink; malformed tree records stop the output parser.
- `qemu/`: QEMU's confinement on a Linux host (#135, threat model G2 tier 1). `test_confine.py`:
  a probe in QEMU's place, under the jail `wasmbox run` builds (Landlock and WasmBox's seccomp
  filter), is denied reading, listing, writing and executing outside the allowlist, creating
  files in the run's directory, TCP and Unix socket connects, AF_INET sockets, io_uring,
  ptrace and process_vm_readv on a sibling, and, where Landlock scopes signals, kill(); it can
  still read the kernel and the input disk and write the output disk. Unconfined, the same
  probe reaches every target (the control).
- `pool/`: the guest pool (#44, ADR 0006). `test_slots.py`, on the Pi (it needs a host QEMU,
  and its cgroup checks a delegated cgroup): input headers above a slot's ceilings refused,
  a version 1 disk given the slot's limits, output, CPU and timeout limits on the pooled path,
  a run needing more than a slot going cold, a `:rw` write never reaching the next run,
  `random_get` differing between slots, each slot used once, a take's descriptors being its
  slot's, a client that drops its slot or is killed mid-run leaving no QEMU, and the client
  refusing a socket directory others can write.

The corpus is protected: tests can be added
through `harness` PRs, and a test is never removed or loosened without Erika's signature.

Populated from milestone 2 on (see design/milestones/README.md, M3).
