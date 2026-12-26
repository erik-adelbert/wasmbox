# STATE

Last updated: 2026-12-26 by Claude.

## Now

**The work is wrapped up (Erika, 2026-12-26).** Every milestone through M3.6 is closed, the
report (`report/wasmbox-tr.md`) is reviewed, M4 is deferred and the Go CLI dropped; no issue
is open. Still scheduled: the nightly fuzz run (an hour on GitHub's arm64 runners) and the
weekly bench run on the Pi, until Erika turns them off. What follows is the history.


**Milestone 0 (harness): complete.** Erika signed off all six items on 2026-12-16
(`design/erika.md`, end of file). Follow-ups are open issues under the GitHub milestone "M0: Harness".
**M1 (Unikraft + WAMR "hello") done: Erika signed it off on 2026-12-17** after the review in
`design/milestones/m1-review.md`. **M2 (complete WASM execution platform) accepted the same day**;
its issues are under the GitHub milestone "M2". **M2 done: Erika signed it off on
2026-12-20** after the review in `design/milestones/m2-review.md`, with ADR 0008 (THP off by
default where it applies, #105) accepted and implemented: `wasmbox run` and `pool` default
to `--thp off` on host QEMU on Linux, `host` elsewhere; only an explicit `--thp` must match a
pool's slot. **AOT spike (#111, Erika's request):** wamrc 2.4.6 builds
against Debian's LLVM 19; an `aot` kernel (build.sh variant, WAMR's loader patched for W^X and
checked mprotect) runs M1's behaviour tests AOT-compiled under TCG
(`design/research/aot-spike/`). wamrc will run on the runner host, contained, with a cache
(Erika). CI builds it (#114); on the Pi, `cpu_work` takes 0.191 s AOT against 4.085 s
interpreted (21×), comparable to wasmtime within the noise of a cross-run ratio
(`bench/README.md`). ADR 0009 accepted (Erika, 2026-12-20). Its work is the milestone "AOT: compiled execution" (#144–#153), between M2 and M3; #144 done (#154: `--input-disk` only in the test launcher); #145 done (#155, the input header's AOT mark). #146 in three PRs: the aot kernel's input rules (done, #156: marked disks only, no wasm, no fuel, no initrd; the `aottest` build for tests and benches); sealed exec (done, #157: one execute grant, during the load, inside a load mapping, then sealed; the `sealprobe` kernel tests it); the loader's separate-mapping path (done, #158: the `aotsep` test kernel, the merge compiled out). #147 in two PRs: the pinned `wamrc` bundle (done, #161: `unikernel/build-wamrc.sh`, its own loader and libraries); its jail (#162: `unikernel/host/wbaot.py`, Landlock with only the bundle and the compile's files, a seccomp allowlist of the syscalls a compile makes, rlimits, a process group killed on every path; `tests/security/aot/test_wamrc.py` with a hostile stand-in). #148 done (#163: opt-in `--aot` and the per-user cache, `unikernel/host/wbcache.py`; #147 closed with it). #149 done (#164: `wasmbox pool --aot`, slots on the aot kernel for `--aot` runs only, by the kernel match; `test_aot_cli.py --pool` on the Pi). #150 done (#165: the blessed list, `unikernel/blessed.json`, protected, and `unikernel/build-blessed.sh`; QuickJS and CPython built in CI to the pinned bytes on two hosts, so decision 11 pins the `wamrc` bundle, not the image, Erika 2026-12-20). #166 fixed every `--aot` run's argv (a version 3 header spilled over it since #156); #167 lets the gate check the lock by a PR's own patterns. #151 done (#168: blessed runtimes run their pinned `.aot` by default, cold, mode `aot-blessed`, `tests/security/aot/test_blessed_run.py`; the list is read from the CLI's code tree, as there is no install step: accepted by Erika, 2026-12-21). #152: blessed runs through the security suites' themes and adversarial CPython and QuickJS scripts (`tests/security/aot/test_blessed_suites.py`: a crafted code object traps on the bounds or the indirect-call check, deep recursion on the stack check; a `:rw` grant stopped by a limit or a trap isn't copied back), the threat model updated for AOT as shipped; a harness PR. #153 done: on the Pi, `--bounds-checks=1` costs 20–50% of the AOT work loops (required: no guard pages), and a blessed CPython run spends about 0.40 s hashing its wasm and `.aot` (QuickJS 34 ms, other modules a stat; `bench/README.md`). Both hashes stay on every run (Erika, 2026-12-21, #173). **The AOT milestone is done: Erika signed it off on 2026-12-21** after the review in `design/milestones/aot-review.md`; M3 (security evaluation, a technical report due 2027-01-03) is in progress: plan accepted 2026-12-21 (`design/milestones/m3-proposal.md`), issues #179–#189. #179 and #180: `tests/security/traps/` (188 trap and control checks, 840 host-call checks: 43 controls and 377 hostile calls, interpreted and `--aot`; all held; bad fds fail with EBADF, a NUL in a path with EILSEQ). Found: under `--aot`, tail recursion is a loop, stopped only by `--timeout` or `--cpu-ms`; an iovec count overflow returns -1, not a WASI errno. #181: `bench/m3_limits.py`, how long a module runs past `--timeout` and `--cpu-ms`, and that `--max-output` and `--memory` hold at the crossing; to run on the Pi (its CI wiring goes with the fuzz workflow's harness PR). #192: fuzzing WAMR's AOT loader (#182, `fuzz/`) found three unchecked fields of an `.aot` (the text section's literal size, a function index off by one, the auxiliary global indexes, which WAMR writes through only with an app heap, and WasmBox's is 0); `unikernel/patches/wamr-aot-bounds.patch` checks them, `tests/security/aot/test_aot_loader.py` proves it on the `aottest` kernel, and the `wamrc` bundle's pin moves with the patch. The loader isn't hardened against hostile `.aot` files (more findings are likely): WasmBox relies on never loading an attacker's `.aot` (ADR 0009), and the patch is defence in depth. Upstream disclosure is Erika's, outside this repo. #182: `fuzz/` (libFuzzer, AddressSanitizer and UBSan in a pinned image; `fuzz-wasm` and `fuzz-aot` load and instantiate each input on WAMR at the pinned commit with our patches; seeds from the test modules and the corpora; `fuzz/README.md`). Five minutes on the interpreter's loader, as the product builds it: nothing found (a few undefined-behavior sites, `NULL + 0`). #197: four more unchecked fields from the AOT loader's target, checked by the same patch and test (35 checks), with the bundle's pin moved again: an element segment's table index, an imported-memory count with no array behind it, a table's initial size over its maximum (for a growable table, instantiation then wrote past the table's storage with an offset and values from the file), and a symbol table's length past its section. The last two each took most of a 30-minute run to find; a further 30 minutes (33 million executions) with all seven checks found nothing. One case of `test_blessed_suites` was flaky (#199: a stray read inside linear memory could end as a clean exit); it is replaced by a read 2 GiB away that always reaches the bounds check. #183: `fuzz-input`, `fuzz-input-aot` and `fuzz-tree` run the guest's own files unchanged (`uk_runio.c`, `uk_grants.c`, Unikraft's `lib/ukcpio`) over a shim of the Unikraft interfaces they use (`fuzz/shim/`): an input disk through `runio_init`, stdin and the output log; a tree region through the check, the extraction and the copy-out. Beyond the sanitizers they check that the log is well formed, that no path leaves `/grants`, that the extractor is never asked for a link, and that an archive written back passes the guest's own check. A minute each: nothing found. On the Pi the trap corpus takes 5.5 minutes and the host-call corpus about 25 (1,680 boots), which put the `kvm` job past its 30-minute limit on main: per merge the Pi runs the trap corpus only, and the host-call corpus on manual and weekly runs (TCG runs it on every PR). #184: `fuzz/targets/output.py` and `archive.py` run the host's `wbio.parse_output` and `copy_back` under atheris (built from its pinned source in the fuzz image; no arm64 wheel exists), each compared with a second reading of the format written in the target: the parse's streams, spans and status, the refusals, and the extracted tree's names, bytes and modes. Five minutes each: nothing found; eight of nine planted bugs reported, the ninth without effect. Next: the nightly workflow (#185, harness). Erika wants AOT as the default (2026-12-19): first #121 (measured on
the Pi, `bench/README.md` "AOT on the Pi: results": AOT runs cpu_work, QuickJS and CPython
16-22x faster on the work part of an arithmetic loop, but wamrc takes 194 s for QuickJS and 12 min and 3.1 GiB for CPython; Erika: benchmarks run only in manual and weekly CI runs, never per
merge, `bench/README.md`), G2 tier 1 (QEMU in a Landlock and seccomp jail on Linux hosts) is #135; #122 (the guest threat model, `design/threat-model.md`, merged; it found that cold runs ran QEMU without seccomp: #126 now
puts `-sandbox on` on every run whose QEMU runs on Linux, cold or pooled), G3 (grants over WasmBox's own state) closed for today's state by #134; then #123 (amend ADR 0009: Erika decided blessed runtimes, pinned in a config file, are AOT
by default, compiled in CI like the kernels; the agent's own wasm is opt-in `--aot`; a
background compile with a budget or a cache comes later). M0 follow-ups #8–#11 merged (#36). Issues #13–#17. Spike (#13), both approaches done under QEMU
TCG, `-cpu cortex-a72`:
- **native port works**: WAMR built into a Unikraft app over musl prints `hello from wasm`, exits
  cleanly with the module's exit code, traps out-of-bounds stores (far, at the edge, and 32-bit wrap),
  stops runaway recursion, grows memory until a clean refusal, serves `random_get`, and grants no
  files (`design/research/m1-spike/native/`, 11 tests, script exits 0 from scratch). The same 11
  pass **under KVM on the Pi** (`m1-native` workflow, #21). Not covered: CPU exhaustion (M3);
- the elfloader baseline prints `hello`, then crashes on exit.

**M3.5 (a smaller host surface) started 2026-12-23** on Erika's word, before M3's sign-off
(the report, #189, still awaits his review). Plan: `design/milestones/README.md`. ADR 0010
and ADR 0011 accepted by Erika the same day. **#212:** the list is drawn from three traces
on the Pi (`bench/README.md`, "Attack surface": 34 calls with the guest running, 11 `ioctl`
requests, nothing executable mapped) plus 13 calls added by reasoning. First stage in the
tree: `wbshim.c` (built to `out/shim/wbshim.so`), `wbjail.run_program`, `--qemu-filter on|off`
on `run` and `pool`, off by default (#222); nothing of it has run under KVM. Its tests
(`tests/security/qemu/test_filter.py`, 100 checks under emulation) and CI steps are in a
protected tree (#223). Under KVM on the Pi, twice (main at `5680038` and `157cbe3`):
`test_filter` 126/126, cold and pooled, interpreted and AOT, QEMU 8.2 inside the list.
Every suite of a push ran both ways on the Pi, green (main at `b7a7038`), and the list
is on by default where it applies (the second `harness` PR; `--qemu-filter off` for
diagnosis). On by default (#228): the Pi's suites green with it, `test_filter` 129/129 (main at
`96048ac`). The benches now record `qemu_filter_cli`, and `bench/m3_surface.py` knows the
list (`--qemu-filter`, `policy.qemu_filter`, `policy.allowlist`). The manual run of
2026-12-23 (51418381733, main at `365101d`) put the host-call corpus (840/840) and the
`bench` and `aot` jobs under the list on the Pi, all green; its results are in
`bench/results/`. `wasmbox run` hello is about 27 ms slower end to end than on 19 December,
cold and pooled, but that compares two commits: about 22 ms of it is the CLI's imports
(not the list). The AOT module's jail and `ctypes` are no longer loaded with the CLI, and the jail no longer loads `platform` (#230; `test_wbio.py` checks the imports): about 8 ms of 90 less at import in the development sandbox; on the Pi the `imported` mark moved from 103 ms after Python's start to 93 (manual run 51733577644), against 81 on 19 December: half of the 22 ms is back, so #230 stays open for the rest: `hashlib` (OpenSSL) was still loaded with the CLI and now loads at the first hash (not measured on the Pi; the next manual or weekly run's mark), and a cold jailed run still loads the jail and `ctypes` after that mark, so its end-to-end gain is smaller than the mark's. The list's own cost, measured on one commit (manual run 51477183473, main at `6bba32f`, `cli` against `cli_filter_off`): about 14 ms on a cold run (3%, quartiles apart) and about 7 ms on a pooled one (2.6%, within the drift between sections); no memory cost (`bench/README.md`). The surface script ran on the Pi under the list (2026-12-23): no call outside it, 32 of its
49 names seen, 46 emulated regions (47 before `highmem=off`). The flash-write test (#227) is done: a probe kernel (`unikernel/build.sh flashprobe`) writes to the machine's flash; without the list the write reaches it, and under KVM with the list QEMU is killed at the write, the run is a host-error, and the next run is normal (`test_filter.py` 133/133 on the Pi, main at `60c54ce`); the request stays out of the list (ADR 0010). A cold QEMU could dump core when killed by a signal other than the CPU backstop's (the list's SIGSYS, a crash), guest memory included: fixed (#244; `test_confine.py`): every QEMU starts with a core limit of 0 (cold, pooled, and in the container), and its machine has `dump-guest-core=off`, because a host that pipes cores to a handler ignores the limit. What such a handler still gets is QEMU's own memory, not the guest's RAM. Not checked on the Pi: its `core_pattern`. Left: the report.
**#214 (tier 2):** ADR 0012 accepted by Erika (2026-12-24, option C): no uid or namespaces for QEMU; tier 2 proper goes to Firecracker's jailer in M3.6 (#239). Its probes (`test_filter.py`, kernel-level) then corrected it: under KVM the allowlist closes three of G2's five residue items (signals, datagrams, leaving the cgroup), not four: `stat` of any path still passes (`newfstatat` with `AT_EMPTY_PATH`, kept for glibc 2.34 to 2.38), and reading `/etc`, `/sys`, `/usr` is open as before; `sendmsg` to a named address would pass on a datagram socket, which QEMU doesn't hold and can't make. G2 in the threat model is rewritten to match. The probes are merged (#251) and pass on the Pi under KVM (`test_filter.py` 139/139, main at `da8541f`); #214 is closed. **M3.5 has nothing left to build**; #230's Pi measurement waits for a manual bench run. **M3.6 (Firecracker):** ADR 0013 accepted by Erika (2026-12-24): `--monitor auto|firecracker|qemu`, two kernel images, containment without root (our jail and filters; Firecracker's default filter allows calls our list kills, and its static binary can't take our preloaded library), cold runs first, the pool decided after the benches. Built so far (#238, first step): the spike's two Unikraft changes are patch files (`unikernel/patches/fc/`), applied for the `fc` variant and taken back after it (a product kernel built after `fc` differs from one built alone only in the three bytes that differ between any two builds: the build is not byte-reproducible, a timestamp by the look of it); `unikernel/build.sh fc` also fetches the pinned Firecracker, checks it and puts it in `out/firecracker/` (a static binary, confirmed). `wasmbox run --monitor auto|qemu|firecracker` (default `qemu`, `$WASMBOX_MONITOR`): Firecracker runs cold, interpreted, from the work directory's binary and the `fc` kernel, with `--no-api --config-file`, inside our Landlock jail and pre-exec seccomp filter and under its own filters; `auto` falls back to QEMU and the result says why (`monitor`, `monitor_fallback`); AOT, `--fuel`, `--pool` and `--kernel` are not under Firecracker yet. **Not run under KVM yet:** here Firecracker starts inside the jail, reads its configuration and stops at the missing `/dev/kvm`; unit tests cover selection and the configuration (`test_wbio.py`). The workflow change for it (the build job builds `fc` and ships Firecracker; the Pi's job runs `test_run.py` with `WASMBOX_MONITOR=auto` and fails on a silent fallback) is merged (#255). **First run on the Pi (2026-12-24, run 51647554133, main at `5bf106f`): guests run under Firecracker through the CLI, inside our jail**: 89 of the suite's 90 checks pass with Firecracker as the monitor (hello-class runs take about 0.09 s wall for the monitor, not a measurement). The one failure was the suite's own: a check expected the kernel's name to be `product`, and under Firecracker the same code is the `fc` kernel; corrected (#256) and confirmed: 90 of 90 on the Pi with Firecracker as the monitor (run 51657252511, main at `bf7c086`). #238 is done. **#239 (containment), first step:** `bench/m3_surface_fc.py` traces Firecracker's system calls and the files it opens, with the comparison against ADR 0010's list; Erika ran it on the Pi (2026-12-24, `bench/results/m3-surface-fc-20261224T211707Z-bf7c0865bcd3.json`, 17 traced runs, common and rare workloads). With the guest running Firecracker made **19 distinct system calls** (QEMU: 34 seen, 47 allowed by its list), and of `ioctl` only `KVM_RUN` and `TIOCGWINSZ`; no `openat`, `mmap`, `mprotect` or `clone` once the guest runs. Six of the 19 are outside QEMU's list (`epoll_ctl`, `epoll_pwait`, `timerfd_settime`, `tkill`, and `prctl` and `seccomp`, each once per run as it installs its own filter). Before the guest it opened only its kernel, `/dev/kvm`, the run's four files, `/etc/localtime` and 22 files under `/sys/devices/system/cpu/cpu0/cache/`: nothing under `/usr`, nothing else under `/etc`. So a jail for Firecracker can drop `/usr`, `/etc` and most of `/sys` (what ADR 0012 left open for QEMU), and a filter of ours can be much shorter than its default. A lower bound: what these workloads made it do. **The shorter jail is written** (`wbcli.make_jail`, `test_confine.py` 48/48 here): Firecracker's Landlock list is itself, `/dev/kvm`, `/sys/devices/system/cpu`, the kernel, the initrd and the run's directory; `/etc/passwd`, a file under `/usr` and a file beside the kernel are denied to it, and it still starts. Not run under KVM yet (`/etc/localtime` is no longer readable: its log is in UTC); it waits for Erika's signature (`design/erika.md` 6s). The jail is merged (#259, signed). **A system-call filter of ours for Firecracker is written** (`unikernel/fc-seccomp.py`, built by `build.sh fc`, passed with `--seccomp-filter`): it keeps Firecracker's own rules for the calls the Pi's trace saw with the guest running, plus eight reasoned ones (the allocator, `fsync`, an interrupted wait, a clock), and drops the rest: 25 calls for the main thread and 18 for the vCPU's against the default's 59, no socket, no `openat`, no `clone`, no `mprotect`, `ioctl` cut to `KVM_RUN` and `TIOCGWINSZ`. Firecracker is started with `TZ=UTC0` and no other environment: its libc would otherwise open the time zone at its first log line, after the filter (found in review). Each thread installs its filter late (read in Firecracker's source: a vCPU's as its thread starts, the main thread's after the machine is resumed), which is why the running set is enough. Here: it compiles with the release's compiler, Firecracker loads it and reaches the missing `/dev/kvm`; **On the Pi under KVM (2026-12-25, main `aa43528`): `test_run.py` 90/90 with Firecracker as the monitor, inside the shorter jail and under this filter** (#259, #260). The test that pins the lists is written (`tests/security/qemu/test_filter.py` section 2b, 158/158 here) and is merged (#261, signed). **ADR 0014 (proposed) is the report on the jailer and what is left open**: a `tkill` to the user's other threads on kernels before 6.12 (Landlock's signal scope closes it from 6.12; tried here on 7.0, reasoned for the Pi's 6.8), guest memory in a core where cores are piped to a handler (Firecracker has no `MADV_DONTDUMP`; a core limit of 1 closes it, read in `fs/coredump.c`), no memory cap on a cold run's monitor, no cap on what it writes to the output disk (an `RLIMIT_FSIZE` of ours closes it), and a short window at boot. It also corrects ADR 0013: a cold run has no cgroup. The jailer needs root for each run; recommended: stay without root (option A). **Erika chose A (2026-12-25).** Its two limits are written: the core limit is 1 byte on every start path (`wbcli.no_core`, the pool, the AOT compiler; the container keeps `ulimit -c 0` and `dump-guest-core=off`), and Firecracker starts with `RLIMIT_FSIZE` at the output disk's size (its exit 151 is a named host-error). `test_confine.py` 51/51 here, with a control showing an abort does leave a core file on this host without the limit. Signed and merged (#263); **on the Pi (2026-12-25, main `1288acd`): `test_run.py` 90/90 under Firecracker with the file-size limit, 89/89 under QEMU, `test_pool` 43/43, `test_confine.py` 49/49, `test_filter.py` 194/194; #239 is closed.** (The Pi pipes cores to a handler, so its "no core file" check can't fail there; the limit of 1 is checked, the kernel skipping the pipe is read in its source.) **#240 started:** `unikernel/build.sh fcfuel` and `fcaot` build the fuel and aot kernels' code for Firecracker (`out/fcfuel/`, `out/fcaot/`, same patches and link check as `fc`), and `wasmbox run` takes them for `--fuel`, `--aot` and blessed runtimes under Firecracker; where one isn't built, `auto` runs QEMU and says which build is missing. Merged (#264). Neither kernel has booted yet (no KVM here). **The suites under Firecracker on the Pi (2026-12-25, main `75db061`, run 51712743231, #265 signed): all green at the first run.** With `WASMBOX_MONITOR=auto` and the no-silent-fallback check (`tests/security/wbmon.py`): `test_runio` 70/70 (58 results under Firecracker, 1 QEMU by `--kernel`), `test_cpu` 11/11, `test_wasi` 62/62, `test_grants` 167/167, `test_aot_cli` 31/31, `test_blessed_run` 28/28, `test_blessed_suites` 23/23 (QuickJS and CPython compiled, on `fcaot`), `test_traps` 189/189 (interpreted and `--aot`); `test_run` 90/90. That is the first boot of `fcfuel` and `fcaot`. The same job's QEMU suites are unchanged and green; the whole job took 42 minutes. Not run under Firecracker, with reasons: `tests/security/README.md`. **#240 closed:** the host-call corpus under Firecracker passed on the Pi (manual run 51733577644, main at `d17c04c`: 841/841, 840 guests under Firecracker), with every other suite of that run green. **#241 started:** no new bench; `m2_coldstart.py` (cold Firecracker beside cold and pooled QEMU, end to end, and the monitor's peak RSS), `m2_cpu.py` (CPU-bound work) and `m3_limits.py` (the limits, interpreted and `--aot`) each measure Firecracker in the same rounds as QEMU where the host can run it, and say so in the result (`bench/README.md`, "M3.6"). Tried here under emulation, where they report that Firecracker has no emulation and measure QEMU as before; the Firecracker arms have never run. **First numbers (the same manual run, `bench/README.md` "Results on the Pi"):** a cold Firecracker hello run takes 262 ms end to end, against 277 ms pooled QEMU and 462 ms cold QEMU; the monitor's peak RSS is 11.2 MiB against 68.9; CPU-bound work costs the same (+0.2%); every limit holds, a little tighter than under QEMU. 169 of the 262 ms are the CLI itself. **The pool decision is proposed in ADR 0015** (recommended: no Firecracker pool, and `auto` prefers cold Firecracker to a QEMU pool): Erika's, `design/erika.md` 6y, with whether the default monitor becomes `auto` (ADR 0013). **Decided (Erika, 2026-12-25): ADR 0015 option A, and the default monitor becomes `auto`.** Both implemented in one harness PR (waiting for Erika's signature, `design/erika.md` 6aa): `--monitor` defaults to `auto`; under `auto`, where Firecracker can run, a run naming a pool goes cold under Firecracker and its result says so (`pool_skipped`), while `--monitor qemu --pool` uses the pool; `--monitor firecracker --pool` is an error. CI's `unikernel` workflow sets `WASMBOX_MONITOR=qemu` for all steps but Firecracker's, and the benches default to QEMU (`bench/m1.py`), so no suite or number moves silently. Merged (#271) and green on the Pi under KVM (run 51815937878, main at `31aec2a`): the two new cases ran cold under Firecracker (`test_aot_cli` 32/32, `test_blessed_run` 29/29); #241 is closed. **#242 done:** `bench/m3_surface_fc.py` also records the filter in force, Firecracker's device set (read from its source: five emulated devices against QEMU's 46) and the exits and device activity from Firecracker's metrics file. Erika ran it on the Pi (2026-12-25, `bench/results/m3-surface-fc-20261225T174404Z-31aec2a41ed2.json`): 19 calls with the guest running (17 in the filter's 25, two are Firecracker installing its main thread's filter after the resume), two `ioctl` requests, nothing refused; 594 to 985 MMIO exits a run reach Firecracker, not fewer than QEMU's 410 to 610: Firecracker narrows the devices and the calls, not the exits. The rows are in `design/threat-model.md` section 9 and the report's 7.2. **M3.6 has nothing left to build.** **#230 done:** the manual run of the evening of 2026-12-25 (51831569394, main at `6e255d0`) has the `imported` mark at 84.3 ms after Python's start (81.0 on 19 December, 103.0 at worst): 19 of the 22 ms are back, and a hello run ends in 254 ms under Firecracker, 269 pooled, 452 cold under QEMU (`bench/README.md`). **#189 done:** Erika reviewed the report on 2026-12-26 and found it OK; at his request it now says that confidential execution is out of scope (M4 deferred: Arm CCA not beyond simulation; the Pi 4's TrustZone is no substitute; WaTZ cited). Nothing is open in M3, M3.5 or M3.6; closing those milestones is Erika's sign-off. #100 (a static Go CLI) dropped for this work (Erika, 2026-12-26). **#213:** `highmem=off` is on the product's command line (guests up to 3 GiB; checked in `test_run.py`; the Pi's suites pass with it under KVM, main at `157cbe3`) and the residue is named in the threat model. The Pi's surface run confirms one region fewer (46, from 47). The Firecracker spike is done (ADR 0011, decision 3): the product's code, built by `unikernel/build.sh fc`, boots and finishes a run under Firecracker v1.19.0 on the Pi, five of five (`fc-spike.yml` run 51499469611, main at `270d37d`; `bench/results/fc-spike-20261224T032225Z-270d37da5544.json`), in about 70 ms from start to exit against QEMU's 253 ms, with 29 MiB peak RSS against 69 MiB (five runs, a size, not a bench). The first run failed on a Unikraft memory-region bug that Firecracker's layout triggers (#234). Erika's decision (2026-12-24): Firecracker becomes a milestone after M3.5, **M3.6: Firecracker as the monitor** (#237 the ADR, #238 the cold path, #239 containment, #240 limits, AOT and the suites, #241 benches and the pool, #242 the surface and the report); nothing of it starts before M3.5 is done.

- `main` is pushed and Erika's signing key is the trusted signer. The repo is **public**, with the
  `main` ruleset (Terraform), fork-PR approval required, and a fine-grained, repo-scoped token in
  the sandbox (expires in March 2027).
- The Pi 4B runner `wasmbox-pi` is registered, hardened (`pi-check admin` 22/22 after the #3 fix and a reboot), and green on `kvm-smoke`, which runs on pushes to main only: no PR runs branch code on the Pi (`kvm` in `unikernel` likewise).
- Merged PRs: #1 Terraform provider pin; #3 Pi IPv6 kept off across boots, no site IPs in CI
  output; #4 local hooks only warn on a stale lock (closes #2); #5 and #6 docs (#6 is the
  first agent PR shown auto-merged through the full pipeline); #7 he/him in protected files, the sign-off
  demo of `gate` (red unsigned, green after Erika's signed commit).

## Blocked on Erika (see design/erika.md)

- Network approvals for any new M1 host, listed in `design/erika.md` §6 when it gets blocked
  (2026-12-17: kraftkit and unikraft.io hosts denied, `sourceware.org` and `fossies.org`
  denied; `www.musl-libc.org` approved, now unused: remove its rule).
- CI's `unikernel` workflow (Erika, 2026-12-21): two TCG build jobs in parallel, `build` (M1/M2, artifact `uk-m1`) and `build-aot` (the aot kernels, `wamrc`, the blessed files and every `tests/security/aot/` test, artifact `uk-aot`); benchmark-only inputs (the quiet kernel, the spike's `wamrc` and `cpu_work.aot`, iwasm, the bench modules, wasmtime) only on manual and weekly runs; `kvm` on pushes to main, manual and weekly runs, not on pull requests. `test_aot_kernel` compiles its `.aot` with the product bundle.
- `unikernel / kvm` stays an optional check (Erika, 2026-12-19; M1 review §6.3): Pi jobs are
  watched after merge and fixed forward.
- Nightly fuzzing (#185): `.github/workflows/fuzz.yml` runs every target each night on a
  GitHub arm64 runner (`fuzz/nightly.sh`, 57 minutes of fuzzing, corpora in the Actions
  cache, each cleaned of inputs that reach an undefined-behavior site). The log has counts
  only and the issues name the target and the run; inputs and logs are uploaded only
  encrypted to the key in the repository variable `FUZZ_AGE_RECIPIENT`, which is Erika's to
  set (`design/erika.md` 6g, done). First scheduled run 2026-12-23: nothing found in any
  target; 3 and 10 undefined-behavior sites in WAMR's two loaders. `bench/m3_limits.py` (#181) is a step of the Pi's
  `aot` bench job, on manual and weekly runs; first run 2026-12-22
  (`bench/results/m3-limits-20261222T224144Z-5f6617818e57.json`): at most 17 ms past
  `--timeout`, 48 ms of CPU past `--cpu-ms`, output and memory exact. Bounds agreed by Erika (100 ms each) and asserted under KVM in
  `tests/security/limits/test_cpu.py` (#181).
- The technical report (#189): a first draft is `report/wasmbox-tr.md`, for Erika's review
  (draft due 2026-12-31, the report 2027-01-03). Its section 7.1 (2026-12-24) reports M3.5 so far: the allowlist, its cost, the flash test, core dumps, `highmem=off`, the Firecracker spike; #212 and #213 are closed with it. The
  host-call corpus passed under KVM on the manual run of 2026-12-22 (840 checks). Nothing in
  the report is pending a measurement; what isn't finished is in its section 9.
- Attack surface (#186): the method is `design/threat-model.md` section 9, and
  `bench/m3_surface.py` measures WasmBox's rows (QEMU's system calls under `strace`, cold and
  pooled; its devices and KVM's exit counters over QMP). Run on the Pi
  under KVM 2026-12-22 (`bench/results/m3-surface-20261222T201138Z-c74f70a12a62.json`): 48
  distinct system calls cold, 24 of them while the guest runs (27 pooled); 720 to 950 VM
  exits a run, 410 to 610 reaching QEMU; 46 devices where the product needs a handful; both
  seccomp filters are denylists. The Pi's `ptrace_scope = 2` has to be lowered for the run
  (`design/erika.md` 6h). The baselines' rows by
  policy, read from Firecracker's and gVisor's sources, are in the threat model's section 9;
  they are not measured (#187 closed on Erika's decision, 2026-12-22). The G2 tier 2
  assessment (#188) is in the report's section 7: tier 2 stays out of M3. Erika, 2026-12-23: the next
  milestone (M3.5, a smaller host surface) opens with an allowlist for QEMU (#212) and a
  smaller machine (#213); tier 2 after them (#214).

## Next (agent)

1. M2 (#37–#45). #37 done: ADR 0004 accepted (virtio-blk input and output disks, serial for logs
   and a trigger; probes in `design/research/m2-io/`). #38 done: `unikernel/host/wasmbox run
   MODULE [ARGS]` boots one fresh guest per run from the two disks (format `unikernel/io-format.md`,
   host `wbio.py`, guest `app/uk_runio.c`); the image no longer depends on the module; 22
   end-to-end runs in `tests/test_run.py`. #39: `--memory` (linear memory limit; guest RAM
   2 x limit + 1.5 x module + 17 x code + 32 MiB, measured; QEMU peak RSS on the Pi is about
   2 x limit + 55 MiB) and the run I/O security corpus (`tests/security/runio/`, #52) are done.
   #40 done (#55): ADR 0005 accepted (`--cpu-ms` from the host for every run; `--fuel`, WAMR
   metering, in a separate fuel kernel because metering costs 8 to 15% on the Pi). #41 done (#57):
   a write past `--max-output` stops the module (status `output-limit`); `--timeout` covers
   sleeping; host memory follows the cap, not the flood (checked for QEMU too on the Pi).
   #42 done: ADR 0007 accepted (an import allowlist: preview1 without proc_raise and without
   WAMR's socket extension; `--dir` grants copied in, `:rw` copied out), all three steps merged
   (#59, #61, #63). #43 (cold start) in progress: `bench/m2_coldstart.py` (#64) times each phase
   of a run (QEMU alone, guest to `main` by its own counter, the module, the exit) and eleven
   one-change variants. Its first Pi run found a regression: M1's own command now takes 437 ms
   to hello, against 277 ms at M1. #49's virtio bus `imply`d virtio-PCI, so the PCI bus and its
   ECAM scan: on QEMU virt with highmem, 8192 config reads (each an exit) and a 256 MiB window
   mapped (`highmem=off` cut 140 ms). The kernel now has no PCI, and build.sh refuses it (#65):
   on the Pi a run of hello.wasm went from 400 to 249 ms to its exit line, and M1's command
   from 437 back to 289 ms. With the banner off too (11 ms), #43 is done: the remaining time is
   mostly QEMU's own start (about 150 ms before the VM exists); see bench/README.md.
   #44 in progress: ADR 0006 accepted, a pool of paused, unbooted QEMUs (`-S`, then QMP `cont`
   once the run's input is written), each used once. QEMU's own start is most of what remains
   (182 ms to ready, of 238), and only not starting QEMU per run removes it; the guest runs no
   code before its input exists. Snapshots keep QEMU's start and clone the CSPRNG state into
   every run. M2's bar (below M1's 277 ms) is already met by #43. Implementation in small
   PRs. Step 1, in review: input header version 2 carries the run's parameters (tag, memory,
   output and tree caps, fuel), with the kernel command line's values as ceilings. `wasmbox run`
   writes it on the cold path too. Step 2, measured on the Pi (bench `paused`): a paused slot
   gives the result 62.1 ms after its input is written and `cont` sent, against 239.8 ms cold
   (ADR estimate: about 56 ms); refilling a slot takes 182 ms. The Pi's runs use KVM's
   in-kernel GICv2 (`kvm-arm-gic`, the GIC-400's virtualization interface; the bench records
   it as `gic`). Step 3, the pool (`wasmbox pool`, `wasmbox run --pool`, unikernel/host/wbpool.py):
   slots used once, descriptors over SCM_RIGHTS to clients of the pool's uid, limits from
   `cont`, per-pid rusage, QEMU under `-sandbox on`, PR_SET_PDEATHSIG and an RLIMIT_CPU
   backstop at `cont`; a run that doesn't fit, `--fuel`, or stdin that isn't a regular file
   goes cold. Tests: unikernel/tests/test_pool.py (needs a host QEMU: the Pi's kvm job, not the
   build job). Each slot has its own cgroup (memory.max: guest RAM + overhead, no swap, OOM kills
   the whole slot; pids.max; the pool's leaf outweighs the slots for CPU; cgroup.kill), in a
   cgroup v2 delegated to the pool (`--cgroup DIR`; `--cgroup none` opts out). The limits hold
   against the guest, not against an escaped QEMU (same uid). The Pi's runner unit has
   ProtectControlGroups=yes and no delegation: #80 delegates the service cgroup (harden.sh:
   Delegate=cpu memory pids, DelegateSubgroup=runner, ReadWritePaths= on that cgroup only, 256
   cgroups at most, linger off and /run/user hidden; pi-check checks all of it; the kvm job
   makes a per-run pool cgroup and requires the cgroup checks). On the Pi: test_pool 33/33
   under KVM with cgroups. For #45: in the runner's sandbox rootless Podman gets no subuid
   range (NoNewPrivileges) and can't mount /proc for a container (ProtectKernelTunables): the
   container baseline needs another way. Then
the `harness` PR test/44-pool-security:
   tests/security/pool/test_slots.py (26 checks with cgroups: v2 headers above a slot's
   ceilings refused for that reason, a v1 disk gets the slot's limits, output/CPU/timeout limits
   on the pooled path, a run needing more goes cold, a :rw write doesn't reach the next run,
   random_get differs between slots, each slot used once, a take's descriptors are its slot's,
   a client dropping its slot or killed mid-run leaves no QEMU, the client refuses an open
   socket directory) in the kvm job, plus harden.sh's graceful runner restart (merged, #81: 26/26 on the
   Pi, random_get differs between slots under KVM). On the Pi (bench/results/
   m2-coldstart-20261218T125830Z-4ddffad54e4a.json): the pooled path takes 63 ms to the
   module's exit where M1 measured 277 ms (#44 done); through the CLI, cold 577 ms against
   pooled 455 ms (the run 260 against 94 ms): `wasmbox run`'s own ~320-360 ms is now the
   larger cost (#83). A paused slot: 27 MiB anon, 35 MiB PSS; refill of 2 slots 265 ms.
   #83: `wasmbox run --json` now carries a timeline (each step's end on CLOCK_MONOTONIC, the
   pool's cont and reap included), and the bench's `cli` section turns it into steps_ms from
   the spawn. On the Pi (#85's bench, Python 3.12): Python's start 101 ms (the 880-line
   script compiled every run), imports 163 ms (wbio, wbpool compiled every run:
   `sys.dont_write_bytecode`), teardown after the output 40 ms, the kernel's SHA-256 16 ms
   (pooled), the go to cont 26 ms; the run's own steps a few ms. Fix 1 (#86): the CLI's
   code is a module (`host/wbcli.py`, `host/wasmbox` a launcher), bytecode cached, os._exit
   once everything is written: on the Pi cold 580 -> 458 ms, pooled 458 -> 328 ms (Python's
   start 70, imports 99, teardown 4-5 ms; bench/README.md, the before/after JSONs). Fix 2
   (#90, with #89's test fix): the pool reads a go before spawning a replacement: go to
   cont 24.6 -> 0.8 ms, pooled CLI 293 ms on the Pi. Fix 3 (#97): the kernel matched by
   its stat (ctime 2 s old, else the hash): 16.3 -> 1.1 ms, pooled CLI 277 ms. Fix 4
   (#99): ctypes, hashlib, secrets imported where used: imports 99 -> 81 ms, pooled CLI
   266.7 ms, cold 426.8 ms. #83 done (pooled 458 -> 267 ms). Left: Python itself (start 68 ms,
   imports 81 ms); a static Go CLI is #100 (needs-erika), once the CLI is stable.
   #45 (baselines): option 1, Erika's choice: `bench/m2_baselines.py`, run by Erika on the Pi
   outside CI (design/erika.md 6e), from CI's `unikernel` artifact (which now carries
   mem_touch.wasm and fc-init, #87). Subjects: wasmbox cold and pooled, iwasm, wasmtime
   natively, in rootless Podman (--cgroups split), under gVisor (runsc do) and in Firecracker
   (its CI kernel, a read-only ext4 root, bench/fc-init.c); workloads hello, cpu_work, mem_touch;
   memory is each run's own cgroup's memory.peak. Checked end to end in a systemd 255 / Podman
   4.9.3 / Python 3.12 rig under TCG (not a result): gVisor (16 KiB pages) and Firecracker (no
   KVM) can only be tried on the Pi. Why not CI: a container can't mount its own /proc in the
   runner's sandbox. Pins in unikernel/pins.sh (gVisor's tarball sha512 upstream, Firecracker's
   sha256 upstream, its guest kernel's sha256 ours). First results on the Pi (KVM,
   m2-baselines-20261218T164401Z-2101ddc1eca9.json, all 7 subjects): hello to its result line,
   wasmbox pooled 346 ms, cold 469, Podman 449 (exit 707), gVisor 545, Firecracker 551; memory
   per hello run 57 MiB for WasmBox and Firecracker, 19-20 MiB Podman and gVisor; cpu_work
   2.07 s in WasmBox against 82-94 ms for wasmtime anywhere (the interpreter, 22-25x). #95 (done):
   64 MiB in use cost WasmBox 52-54 MiB because of QEMU's transparent huge pages: with THP off,
   64.0 MiB (KVM; TCG the same); and THP adds ~23 MiB to every VM (hello 69.2 against 46.5
   MiB): running QEMU without it is #105: `wasmbox run`/`pool --thp off`
   (opt-in, default unchanged; the pool matches it like accel), measured on
   the Pi (bench/README.md #105): off saves 22.6 MiB of a cold run's 69.1 MiB peak (pooled: 23.4
   of 69.2) and 5.5 of a paused slot's 27.2 MiB, for +6.1 ms pooled (+2.4%) and +25.7 ms cold
   (+6%, about 14 ms of it the CLI's ctypes load and preexec_fn, avoidable); no compute
   difference visible.
   ADR 0008 (proposed) makes off the default; waiting for Erika. #94 (done): iwasm's -Os (CMake MinSizeRel) was
   the gap; at -O2 iwasm runs cpu_work within about 1% of WasmBox (4.23 against 4.19 s on
   the Pi); the closest native build (A72, no hardening) is 2.5% faster, so the VM with gcc 14
   and musl costs ~2-3%; A72 tuning changes nothing measurable, Ubuntu's hardening ~4%; the iwasm baseline is now
   -O2 (iwasm-Os kept). gVisor needed an AppArmor profile (erika.md 6e).
2. M1: the product build lives in `unikernel/` (#15, done): `make m1-build`/`m1-run`/`m1-test`,
   16 behaviour tests, the `unikernel` workflow (TCG, then KVM on the Pi). Paging and W^X are on,
   with `tests/security/wx/` (#24, done); host allocations can't crash the guest (#28, done).
   Measured on the Pi (#16, #17, `bench/m1.py`, `bench/results/m1-*.json`): hello takes about
   277 ms and 82 MiB of QEMU RSS in the unikernel, against 12.5 ms and 1.8 MiB for iwasm and
   62 ms and 21 MiB for wasmtime (medians, each including ~12 ms of spawn overhead). Most of the
   unikernel's time is before its first console output (QEMU start and boot). M1 is done.

## Known facts / gotchas

- The sandbox has **no /dev/kvm**: QEMU TCG only. Performance numbers come from the Pi only.
- KVM works on the Pi (`kvm-ok`) and on Erika's Mac through colima (`--vm-type vz --nested-virtualization`).
- The Pi 4B has **GICv2**: guests need `gic-version=2` (or `host`).
- The Pi 4's Cortex-A72 is **ARMv8.0**: no LSE atomics, no `RNDR`. Unikraft's defaults build for
  v8.5 (via `LIBUKRANDOM_LCPU`). Build with `MCPU_ARM64_CORTEX_A72` and test under TCG with
  `-cpu cortex-a72`, never `-cpu max` (see `design/research/m1-spike/`).
- Unikraft's kernel command line: the first word is `argv[0]` and is never parsed as a parameter.
- QEMU's `virt` machine enumerates virtio-mmio devices in **reverse order**; Unikraft's
  `uk_blkdev_sync_io` hangs without a queue event callback; its 9p client asserts at unmount when
  files are still open. See `design/research/m2-io/`.
- Unikraft compiles with `-U __linux__`: any `#ifdef __linux__` code in a ported library is
  silently dropped. In WAMR, that disabled the native stack overflow check
  (`design/research/m1-spike/README.md`, finding N3).
- **W^X needs paging** (`LIBUKVMEM`, `LIBPOSIX_MMAP`, `ENFORCE_W_XOR_X`, on since #24). With
  paging, anonymous memory is allocated on first touch, so running out of RAM crashes the guest
  instead of failing `mmap()`: `unikernel/app/uk_memmap.c` maps linear memory with `MAP_POPULATE`;
  the Unikraft heap is demand-paged over the same frames, so 16 MiB stays free for it and WAMR's
  host allocations are checked against free RAM (`uk_malloc.c`, #28). An exec from
  heap memory is stopped only by a `ukvmem` assertion: keep `LIBUKDEBUG_ENABLE_ASSERT`.
- `unikernel/run.sh` exits with the module's status (125 on a WAMR exception or a guest crash,
  124 on timeout);
  the timeout is the only CPU limit.
- WAMR's macros come from its Linux CMake build. Under Unikraft three were wrong and failed
  silently (stack check off, `random_get` broken, `memory.grow` always refused): finding N3, N6, N7.
  Every port fix gets a behaviour test.
- The musl tarball comes from snapshot.debian.org (pinned by sha256), fetched on the host and
  mounted in: lib-musl doesn't check its own download. Not www.musl-libc.org: its outages and
  20 s timeouts stalled every CI build.
- Claude Code project hooks are live in the agent's session as soon as `.claude/settings.json`
  exists. The guards also apply to the agent's own work.
- Docker in the sandbox runs the toolchain container as root (uid mapping), so `make check` writes nothing to the tree.
- The repo is public: **no site-specific network details** (IPs, router models, ISP, usernames) in
  committed files, issues, PRs or CI output (Actions logs are public too). They live in
  `infra/pi/site.env` on Erika's Mac (gitignored).
- Harness changes (since #4): the agent commits and pushes with a stale lock (the hooks warn),
  `check` and `gate` stay red, and Erika adds a signed commit with the updated lock.
- The agent commits only in the shared working tree, where the git hooks are installed, never in
  a scratch clone (a clone has no hooks, which amounts to bypassing them).
- Ubuntu 24.04 Pi images can lack the `noble-updates` apt source, and Raspberry Pi Imager
  pre-fills `~/.ssh/id_rsa.pub`: see `design/pi-setup.md` §1–2.
- systemd-networkd re-enables IPv6 on the links it manages, despite `sysctl all.disable_ipv6=1`:
  netplan needs `link-local: []` and `accept-ra: false` (done by `harden.sh`).

## Decisions log

- 2026-12-15: devcontainer for the toolchain; GitHub issues for tasks; auto-merge allowed for non-protected PRs; Pi 4B as KVM runner; repo **public** (rulesets unavailable on private Free); license **Apache-2.0**.
- 2026-12-16: Pi runner on the ISP-box side of the double NAT, IPv6 off; Pi docs kept generic, site values in gitignored `infra/pi/site.env`.
- 2026-12-16: `infra/pi/*` is protected. Local hooks only warn on a stale lock (#2, option 2); the server-side checks are unchanged.
- 2026-12-16: Milestone 0 signed off by Erika (all six items).
- 2026-12-17: M1 accepted by Erika as written. Plan for #13: elfloader baseline first, then the
  native port time-boxed to ~3 days, then an ADR on measured results. Sources from GitHub at pinned
  commits, not kraftkit's index.

- 2026-12-17: Erika accepted ADR 0001 (harness trust model) and ADR 0002 (WAMR as a native Unikraft app).
- 2026-12-17: Erika accepted ADR 0004 (run I/O over a read-only input disk and a fixed-size output disk, virtio-blk).
- 2026-12-17: Erika accepted ADR 0003 (WAMR fast interpreter for M1, no JIT in the guest, AOT deferred to M2).