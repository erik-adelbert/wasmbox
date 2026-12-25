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
  Crafted disks go through the test launcher, `unikernel/tests/wasmbox-test`; the product CLI
  refuses `--input-disk` (#144, ADR 0009 decision 4), checked first. Version 3, the AOT mark
  (#145): the product and fuel kernels refuse a well-formed marked disk, and the test launcher
  refuses to boot one on the aot kernel (also through a symlink) or a kernel outside the build's
  `out/` (also a look-alike `out/product/`). The aot kernel takes nothing but marked disks
  (`aot/`), so no crafted disk runs native code on it.
- `limits/`: CPU limits (#40, ADR 0005). `test_cpu.py`: an infinite loop stops on `--fuel`
  (status fuel) and on `--cpu-ms` (cpu-limit), a random_get loop that barely uses fuel stops on
  `--cpu-ms`, and the wall clock stops a module when no other limit is set. Under KVM the
  loop gets at most 100 ms past `--timeout` and 100 ms of QEMU's CPU past `--cpu-ms` (#181;
  bounds agreed by Erika after the Pi's first measurement, 17 ms and 48 ms at worst).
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
  symlink; malformed tree records stop the output parser. `test_state.py` (#134, threat model
  G3): a `:rw` grant over WasmBox's own state (its code and bytecode cache, the work directory
  and the default one, the kernel's and initrd's directories, the pool's directory) is refused,
  equal, holding or inside, through symlinks on either side (a symlinked kernel or pool socket
  included), with the work directory moved, and before it exists; any grant over the pool's
  directory too. Controls: grants beside the state, and inside the kernel's directory, pass.
- `wbmon.py` (#240): the suites that start guests through `wasmbox run` (`runio/`, `limits/`, `wasi/test_wasi.py` and `test_grants.py`, `aot/test_aot_cli.py`, `test_blessed_run.py` and `test_blessed_suites.py`, `traps/`) run a second time on the Pi with Firecracker as the monitor (`WASMBOX_MONITOR=auto`). Where `WASMBOX_EXPECT_MONITOR` is set, a suite fails if a run went under the other monitor without naming something only QEMU does (`--kernel`, `--qemu-filter on`), or if none ran under the expected one. `wasmbox`'s default monitor is `auto` (ADR 0013, decided 2026-12-25), so CI's workflow sets `WASMBOX_MONITOR=qemu` for every step that doesn't name Firecracker: the QEMU suites stay QEMU's. A case about the pool, which is QEMU's (ADR 0015), passes `--monitor qemu` itself and is counted apart; under `auto` the same suites also check that a run naming a pool goes cold under Firecracker and says so (`pool_skipped`). Not run under Firecracker, and why: `wx/`, `aot/test_aot_kernel.py` and `test_aot_loader.py` boot test kernels or crafted AOT disks, which only the QEMU kernels take (ADR 0009 decision 4), and the code they test is the same in both builds; `pool/` and `test_aot_cli.py --pool` (the pool is QEMU's, ADR 0015); `qemu/test_filter.py`'s runs (QEMU's allowlist; Firecracker's own filter is pinned in its section 2b) and `aot/test_wamrc.py`, `test_blessed.py` and `wasi/test_state.py`, which start no guest.
- `qemu/test_filter.py` section 2b pins Firecracker's seccomp filter (#239): the calls each of its threads may make, checked over every call number against the compiled programs, and by the kernel on a child under each.
- `qemu/`: QEMU's confinement on a Linux host (#135, threat model G2 tier 1), and Firecracker's (#239: its jail holds no system directory; probed with Firecracker itself, which says whether it could open a file given as its configuration). `test_confine.py`:
  a probe in QEMU's place, under the jail `wasmbox run` builds (Landlock and WasmBox's seccomp
  filter), tries each escape, and each must fail with the errno of the layer meant to stop it:
  reading, listing, writing and executing outside the allowlist and creating files in the run's
  directory (Landlock); Unix connects, AF_INET sockets, io_uring, ptrace and process_vm_readv on
  its own child, and chmod, chown, utime, setxattr and truncate outside (seccomp); TCP (Landlock
  alone, ABI 4+); kill() outside (ABI 6+). It can still read the kernel, the input disk and its
  own /proc entry, write the output disk and bind a socket in the run's directory. Unconfined,
  the same probe reaches every target (the control). No core dump of guest memory
  (#244): whatever `wbcli.spawn` starts, as it starts a cold QEMU, has a core limit of 1 byte (ADR 0014: the kernel ignores 0 where cores are piped to a handler, and skips the pipe for 1),
  with or without a CPU limit; the container's command sets it too; and QEMU's machine has
  `dump-guest-core=off` on every path, for hosts that pipe cores to a handler.
  `test_filter.py` (#212, ADR 0010): QEMU's system-call allowlist once the guest runs. The
  list's decisions, one by one and as a whole (exactly 47 calls allowed, two answered with an
  error number, every other killed; `ioctl` by request, no
  executable or file mapping, `clone` only for a thread, `tgkill` only on itself, nothing
  opened for writing), with a BPF interpreter; the kernel enforcing it on a child process
  (calls inside pass, calls outside die of SIGSYS; G2's residue tried as an escaped QEMU
  would, ADR 0012: a datagram by `sendto` and a `stat` by `statx` or plain `newfstatat` die,
  and two things that pass are recorded as residue: `sendmsg` to an address on a datagram
  socket, `newfstatat` with `AT_EMPTY_PATH` and a path); the library `wbshim.so` loaded into a
  program (no filter or a malformed one: exit 125; with one, nothing filtered until an
  `ioctl(KVM_RUN)`, then every thread); a library that is missing or whose path the loader
  would split is an error before QEMU starts. Under KVM only: runs under the list end as
  without it, cold and pooled, interpreted and AOT; every thread of a running guest's QEMU
  has three filters more than the test, cold and pooled; a library that does not load stops
  the run with a host-error (the launcher's count is the guard); a run that asks for no list
  does not take a slot that has one; the list is on by default, and the flag or the variable turns it off.
  Under emulation the flag is refused, the default doesn't apply, and those checks are
  skipped by name. A guest kernel that leaves the list (#227): `flashprobe.c` replaces the
  unikernel's `main.c` (`unikernel/build.sh flashprobe`) and writes to the machine's flash,
  for which QEMU must ask KVM to remove a memory slot. Without the list, on any host, the
  write reaches the flash (the control); under KVM with the list, QEMU is killed at the
  write, the run is a host-error that says so, and the next run is normal.
- `aot/`: the aot kernel's input rules (#146, ADR 0009 decisions 2 and 3). `test_aot_kernel.py`
  boots `aottest` (the aot kernel's code, built apart: the test launcher never boots crafted
  marked disks on `aot`): a marked disk with a real `.aot` runs; refused, each by its rule, with
  the disk unchanged and nothing run: an unmarked `.aot` (versions 1 and 2), wasm under the mark,
  fuel in the header or on the kernel command line, a mark other than 1, an XIP `.aot`, an `.aot`
  without its relocation section, and a boot with no disks (the initrd path). On `aotdeny`
  (every execute grant refused) the real `.aot` fails to load. Sealed exec (decision 8): the
  `sealprobe` kernel (`sealprobe.c` in place of `main.c`, the aot kernel's config) drives the
  mapping layer as a loader would, and each of its checks must print ok: W and X never together;
  execute granted once, only during the load, only inside a mapping `os_mmap` made during it;
  then `mprotect`, `os_munmap` and `MAP_FIXED` over the sealed code refused, the code still
  running. The loader's separate-mapping path (`aotsep`: the merge of `.text` with `.data`
  compiled out, `unikernel/patches/wamr-test-no-merge.patch`) runs the real `.aot` under the
  seal and refuses XIP and a missing relocation section as the merged path does. Unikraft's
  assertions stay on (decision 9): in `unikernel/defconfig`, and in each aot-family kernel's
  effective config where it was built (CI's TCG job); no `NDEBUG` for WAMR's sources.
- `aot/test_wamrc.py`: `wamrc` contained (#147, ADR 0009 decisions 5 and 6), through
  `unikernel/host/wbaot.py`. The real `wamrc`, from the pinned bundle, compiles `cpu_work.wasm`
  in its jail (to the same bytes as CI's spike `.aot`). A stand-in for a `wamrc` that a hostile
  module took over (`fakewamrc.c`, run exactly as `wamrc` is) fails the compile when it hangs,
  spins, exhausts memory, writes past its cap, writes something not an `.aot`, an `.aot` with an
  LSE atomic, or a symlink in place of its output, or floods its log (the CLI's memory stays
  flat); a well-formed `.aot` passes, and one written after starting a thread fails (no
  thread). Its escape attempts are each blocked and leave no trace: TCP, UDP and Unix
  connects or datagrams (to sockets the test holds), reading or writing the user's files,
  creating a file anywhere, unlink, chmod, a signal to another process (`kill`, or SIGIO
  through a chosen owner), a change to another process's limits, priority or CPUs, `setsid`,
  `setpgid`, fork, exec; no process of it outlives the compile. Its seccomp allowlist is also
  run in a BPF interpreter, so its decisions are checked whatever the kernel's Landlock scopes.
  A bundle that doesn't match its `SHA256SUMS` is refused.
- `aot/test_blessed.py`: the blessed list and the build of its `.aot` files (#150, ADR 0009
  decision 11). The list parses (every pin a sha256, https URLs, plain names) and pins wbaot's
  flags; a bad pin is refused. With the hostile stand-in for `wamrc`, the build refuses, writing
  nothing and removing a stale file: an `.aot` other than the pinned one, one with an LSE
  atomic, a wasm other than the pinned one, another bundle, other flags. Where the build ran
  (CI), each `out/blessed/*.aot` has exactly its pinned sha256 and size.
- `traps/test_traps.py`: the WASM trap corpus (#179, M3). Every check that keeps a module in
  its sandbox, crossed one at a time, interpreted and `--aot` (73 cases each):
  - loads and stores at every width just past memory, at 2^32 - 1, through offsets;
  - `memory.grow` under `--memory` and the module's own maximum;
  - `memory.fill`, `memory.copy` and `memory.init` across the end of memory or the segment;
  - `call_indirect` past the table, into an empty slot and with the wrong type;
    `table.get` and `table.set` past the table;
  - non-tail recursion; `unreachable`; division by zero; `INT_MIN / -1`; NaN and out-of-range
    float conversions.

  Each case must trap with WAMR's exception named, print only what came before, and leave a
  `:rw` grant as it was. A control one step inside each bound must exit 0 and write back.
- `traps/test_hostcalls.py`: the WASI host-call abuse corpus (#180, M3). Each allowlisted
  import is called with hostile arguments: pointers at and across the end of memory and at
  2^32 - 1, lengths and counts of 2^32 - 1, iovecs past memory or overlapping, fds never
  opened at every fd argument, a directory used as a file, and paths that are long, contain a
  NUL, use `..` or are absolute; every other path argument is a real name. That's 377 cases and
  43 controls in each mode. Each call must return an errno (the guest then keeps working; EBADF
  for a bad fd, EILSEQ for a NUL), or WAMR's -1 on an iovec count overflow, or trap on WAMR's
  bounds check. Each control must get past the argument checks. A file outside the grant,
  one case's `..` target, must stay unchanged.
- `aot/test_aot_loader.py`: the AOT loader's bounds checks (#192, #197,
  `unikernel/patches/wamr-aot-bounds.patch`). Fuzzing the loader found seven fields of an
  `.aot` that WAMR 2.4.6 used unchecked. The `aottest` kernel must refuse, by the check's own
  message:
  - a text section whose literal size exceeds it;
  - a relocation against the function one past the last;
  - auxiliary global indexes (`__heap_base`, `__data_end`, the stack top) out of range.
    WAMR writes through the heap-base index only with an app heap, and WasmBox's is 0;
  - an element segment for a table that doesn't exist;
  - a table whose initial size exceeds its maximum, defined or imported. When the table is
    growable, instantiation writes the segment's values past the table's storage;
  - a non-zero imported-memory count;
  - a symbol table longer than the relocation section that holds it.

  Controls run the `.aot` as compiled, with each index at the last global, with a passive
  segment whose table index is out of range, and with the table's maximum over its initial
  size. WasmBox never loads an `.aot` the attacker supplies (ADR 0009), so this is defence
  in depth.
- `aot/test_blessed_suites.py`: blessed runs through the security suites' themes, and
  adversarial scripts (#152, ADR 0009 decision 10). Blessed CPython and QuickJS, each run
  checked to be `aot-blessed`: the environment is what was given, nothing outside the grants
  exists, sockets are unsupported; a `:ro` write and `..` out of a grant fail, `:rw` writes
  come back, the rest is untouched; output over the cap is `output-limit` within it, binary
  output is intact, forged status lines are output; an allocation over `--memory` is the
  runtime's own error, one within it succeeds, a limit below the initial memory is refused; a
  busy loop, once running, is `cpu-limit` or `timeout`; a `:rw` grant written, then stopped by
  a limit or a trap, is as it was. Adversarial, each asserting the exact WAMR exception: a
  crafted CPython code object reading a pointer 2 GiB past its constants, outside linear
  memory under the default limit, traps on the bounds check, never on CPython's abort or as an exit (#199: an index
  that stays inside memory reads whatever lies there and proves nothing);
  and recursion past the native stack (Python, C, QuickJS) traps
  on the stack check ("native stack overflow").
- `aot/test_blessed_run.py`: blessed runtimes run AOT by default (#151, ADR 0009 decisions 1,
  4, 10 and 11), through `wasmbox run` with QuickJS and a work directory of the test's own. The
  blessed wasm runs its pinned `.aot` on the aot kernel, cold, mode `aot-blessed`, compiling
  nothing; one byte off, it runs interpreted; `--interp` and `--fuel` interpret, `--aot` takes
  the blessed `.aot`; other wasm never boots the aot kernel without `--aot`; a pool never
  serves a blessed run. The `.aot` is checked by its bytes before every boot: flipped (size and
  times kept), truncated, a symlink, a directory or a FIFO refuse the run; only a missing one
  falls back to the interpreter, saying why. `:rw` grants over the blessed files, below them,
  through a symlink, or over the code tree holding the list are refused; read-only ones aren't.
  An `--aot` module's argv arrives intact (#166).
- `aot/test_aot_cli.py`: `wasmbox run --aot` and its per-user cache (#148, ADR 0009 decisions
  1, 4 and 7), through the CLI on the aot kernel and the real `wamrc`. The modes reported
  (`interp` for plain and `--interp` runs, on the product kernel; `aot` on the aot kernel, a
  miss then a hit); `--aot --fuel` and `--aot --interp` refused; a compile that fails is a host
  error, never a fallback. The cache directory refused with group bits, as a symlink, or of
  another uid. A damaged entry (a flipped byte, a bad `.json`, the `.aot` swapped for a symlink,
  an LSE atomic planted with a matching `.json`) is removed and compiled again, never booted.
  `:rw` grants over the cache or a directory holding it refused. Eviction least recently used
  first, never the entry just inserted. `--aot` with a pool that isn't there runs cold, saying
  why. With `--pool` (#149, on the Pi), the same checks run through an `--aot` pool of the test's
  own: every `--aot` run that boots must have run pooled, and a plain run at that pool goes cold
  (its kernel isn't the pool's).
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
