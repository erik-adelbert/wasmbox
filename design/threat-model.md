# WasmBox: the guest threat model

Status: draft for review (#122). It is the threat model ADR 0003 condition 3 and ADR 0009
decision 9 require before AOT ships. Each claim cites the code, test or ADR that backs it. A
claim that nothing backs says so.

## 1. What WasmBox protects, and from whom

**The attacker** writes the module: any WebAssembly bytes, plus its argv, environment, stdin
and the contents of the directories the caller grants. Typically that is code an AI agent
generated, and the attacker may have steered the agent. The attacker knows WasmBox's code (the
repository is public) and can make the module behave adaptively: probe, time, retry within one
run. The attacker does **not** control the host user, the CLI's flags, the kernels or the CI.

**Assets**, in order:
1. **The host:** the user's files, processes and credentials, and anything the host can reach
   on the network.
2. **Other runs:** their inputs, outputs and grants, before, during and after this run.
3. **The result's integrity:** the exit status, the output and the files copied back are what
   the module really produced, never forged.
4. **The host's availability:** CPU, memory and disk stay within the limits the caller set.

**Out of scope:**
- **Same-uid processes.** Anything running as the user who runs `wasmbox` is trusted: it can
  already read the user's files, write pool slot disks (the pool hands `in.img` to any
  same-uid client, ADR 0006), and run QEMU itself.
- **The harness and CI** (ADR 0001).
- **Physical access, the host kernel and the hypervisor's own correctness** (KVM, firmware).
  WasmBox relies on them and doesn't test them.
- **Covert channels between two runs that both cooperate**, and timing side channels between
  concurrent runs on shared cores. Not mitigated, see §6.

## 2. The layers between the module and the host

From the module outward. An attacker has to break each layer in turn; the outer layers don't
assume the inner ones hold.

| # | Layer | What it enforces | Backed by |
|---|---|---|---|
| L1 | **WAMR, fast interpreter** (default) | wasm semantics: bounds-checked linear memory, typed calls, no access to native memory | WAMR 2.4.6, pinned (`unikernel/pins.sh`); behaviour tests (`unikernel/tests/`) |
| L2 | **The WasmBox guest** (Unikraft, one address space, EL1) | the import allowlist; grants copied into ramfs; output through the output disk only; `--memory`; fuel; W^X | ADR 0007, ADR 0004, ADR 0005; `tests/security/wasi/`, `runio/`, `limits/`, `wx/` |
| L3 | **The VM boundary** (KVM, QEMU) | the guest sees two virtio-blk disks (input read-only), a PL011 UART and nothing else: `-nodefaults`, `-nic none` | ADR 0004; `unikernel/host/wbcli.py` `qemu_command`; `tests/security/wasi/test_wasi.py` (no NIC) |
| L4 | **QEMU's containment on the host** | pool slots: seccomp (`-sandbox on`, no spawn, no privilege change), a cgroup per slot, PDEATHSIG, no core dump. Cold runs: `RLIMIT_CPU` and the CLI's timeout only (gap G1) | ADR 0006; `wbcli.py` `pool_main`; `tests/security/pool/` |
| L5 | **The host CLI** | parses only the output disk, after QEMU has exited; validates every record; copies `:rw` grants back only through its validator | ADR 0004, ADR 0007; `tests/security/runio/`, `wasi/test_grants.py` |

### L1: the interpreter

The module's code is data that WAMR's C code interprets. To reach native code execution, the
module needs a memory-safety bug in WAMR's interpreter, loader or WASI layer. No JIT runs in the
guest (ADR 0003 decision 2). WAMR's assertions stay on (M2 review, gap 7).

### L2: the guest

- **Imports:** only preview1 minus `proc_raise`, checked at load. The guest refuses WAMR's
  socket extension, `wasi_unstable` and any other module name (ADR 0007 §1;
  `test_wasi.py`). The kernel implements no socket syscall (`test_wasi.py`, a symbol check).
- **Files:** the module sees only its grants, copied into ramfs, at the guest paths the caller
  chose. A read-only grant can't change on the host; a `:rw` grant comes back only through the
  host's validator (ADR 0007 §2; `test_grants.py`).
- **Memory:** `--memory` caps linear memory, initial and grown (`test_runio.py`). Guest RAM is
  sized for the run and the host refuses a run larger than the machine (`wbcli.py`
  `run_ram_mib`).
- **CPU:** `--cpu-ms`, `--fuel` (fuel kernel only) and `--timeout` (ADR 0005; `limits/`).
- **Output:** a fixed-size disk, so the cap holds by construction (ADR 0004).
- **W^X:** no mapping is writable and executable; in the product kernel no mapping becomes
  executable at all (`unikernel/app/uk_memmap.c`; `tests/security/wx/`). A fault on executing
  heap memory is stopped by a Unikraft assertion, not a proper fault (M1 review, gap 1), which
  is why assertions must stay on.

L2 assumes L1 holds. Once a module runs native code in the guest, every L2 control is
bypassable: the code runs at EL1 with the guest kernel. What remains is L3.

### L3: the VM boundary

This is the layer that keeps the host safe from a fully compromised guest. Its attack surface
is what the guest can reach:
- **QEMU's device models:** two virtio-blk devices over the MMIO transport (`discard=off`,
  `write-zeroes=off`, raw images), and the PL011 UART. No network device, display, USB or
  other device (`-nodefaults`, `-nic none`, `-display none`, `-monitor none`).
- **KVM:** the vCPU's exits, HVC and PSCI calls, and the virtual GIC (GICv2 on the Pi 4).
- **The input disk is read-only at QEMU** (`readonly=on`). The ADR 0004 probe shows that holds
  even when the guest bypasses its own driver's check.
- **The host reads the output disk only after QEMU has exited** (ADR 0004), so a guest can't
  race the parser.

QEMU and the host kernel come from the distribution (Ubuntu 24.04 on the Pi). WasmBox records
QEMU's version in every result but doesn't pin or patch it.

### L4: QEMU on the host

- **Pool slots** (ADR 0006): each QEMU has a seccomp filter (`-sandbox on,obsolete=deny,
  elevateprivileges=deny,spawn=deny,resourcecontrol=deny`), its own cgroup with a memory
  ceiling, PDEATHSIG and no core dump. A QEMU escape still runs as the pool's uid: the uid is
  shared by every slot (gap G2).
- **Cold runs**: QEMU runs as the user, under `RLIMIT_CPU` (with `--cpu-ms`) and the CLI's
  timeout. **There is no seccomp filter on the cold path** (gap G1).

### L5: the host CLI

- **Results can't be forged.** A run's tag is random, on the kernel command line, and never
  visible to the module (`unikernel/run.sh`; `test_runio.py`). The status comes from the output
  disk's final record, parsed after exit; WAMR exception texts are matched exactly, because a
  module can choose names that appear in them (ADR 0005).
- **Copy-back** refuses hostile archives (names, types, links, repeats, order, limits,
  truncation) and leaves the host directory unchanged on any refusal (`test_grants.py`).
- **The CLI never follows a path from the guest:** grants are archives the host packs and
  unpacks, not shared filesystems (ADR 0007).

## 3. Same-uid trust, and what follows from it

The CLI, the pool and the caller run as one user, and that user is trusted. Two rules follow:
1. **What crosses into the guest is built by trusted code.** The CLI builds input disks; the
   pool hands its disk descriptors only to a same-uid client (`SO_PEERCRED`, a 0700 directory,
   a 0600 socket: ADR 0006).
2. **The module must never become a writer of WasmBox's own state.** Today a `:rw` grant over
   the user's home would let a module's copy-back write anywhere in it, including the pool's
   directory or a future AOT cache. Nothing refuses such a grant yet (gap G3; ADR 0009
   decision 4 requires it before AOT).

## 4. AOT: what changes

ADR 0009 proposes AOT; Erika wants it as the default (#123). With AOT:

- **L1 disappears.** The module runs as native code produced by `wamrc` and LLVM 19. What keeps
  it inside its linear memory is the code they emitted: bounds checks (`--bounds-checks=1`:
  WasmBox has no guard pages), stack checks, and indirect-call type checks. A bug that drops
  one gives the module the whole guest at EL1.
- **The trusted base grows** by LLVM's code generation, `wamrc`, and their build. `wamrc`
  itself parses hostile wasm on the host, so it must run contained (ADR 0009 decision 6).
- **The runtime can't verify how an `.aot` was compiled.** Provenance replaces verification:
  the guest runs only what the CLI compiled with the fixed flags (ADR 0009 decisions 2 and 4).
- **L2's controls no longer bind the module's own code**, only WAMR's C code. AOT code can
  rewrite page tables, clear `WXN`, call the guest's `mprotect`, skip WASI and write the output
  disk directly. Each guest is used once (ADR 0006), so nothing outlives the run, but its
  result is then the module's word: a module with EL1 can read the run's tag from guest
  memory and write any status record it likes. It still can't touch another run's result:
  every run has its own disks.
- **L3 faces the module directly.** Interpreted, reaching QEMU's virtio or KVM's HVC
  interface first needs a WAMR exploit; with AOT it is ordinary code. The module can:
  - send arbitrary virtio-mmio descriptor chains to QEMU's block devices;
  - issue HVC and PSCI calls, cache maintenance and system-register accesses KVM traps;
  - read the virtual counter at full resolution, and build speculative-execution gadgets on
    the A72 (Spectre v2 and BHB, speculative store bypass).

  So L4 matters more: G1 and G2 become worth closing before AOT is the default.
- **Fuel has no meaning.** WAMR meters only the interpreter; `--cpu-ms` and `--timeout` remain
  (ADR 0009 decision 2).

## 5. Controls and evidence

| Threat | Control | Evidence |
|---|---|---|
| Module reads or writes host files | no filesystem but copied grants; read-only grants unchanged; copy-back validated | `wasi/test_grants.py` |
| Module reaches the network | no NIC, no socket syscall, socket imports refused | `wasi/test_wasi.py`; `-nic none` |
| Module calls an unlisted host function | import allowlist at load | `wasi/test_wasi.py` |
| Module exhausts host memory | `--memory`, guest RAM sized per run; pool slot cgroups | `runio/test_runio.py`; `pool/test_slots.py` |
| Module exhausts host CPU | `--cpu-ms`, `--fuel`, `--timeout` | `limits/test_cpu.py`; `pool/test_slots.py` |
| Module fills the host disk | fixed-size output disk; copy-back capped by `--dir-out-max` | ADR 0004; `wasi/test_grants.py` |
| Module forges its result | random tag outside the module's view; status from the final record, after exit | `runio/test_runio.py` |
| Module crafts input to the guest's parser | the guest refuses every malformed input disk before running anything | `runio/test_runio.py` (one case per rule of `io-format.md`) |
| A run sees an earlier run's data | each guest and each slot used once; fresh disks; `:rw` writes don't reach the next run | `pool/test_slots.py` |
| Native code injected through a WAMR bug | W^X, no executable mapping in the product kernel | `wx/test_wx.sh` |
| An escaped QEMU | pool: seccomp, cgroup, PDEATHSIG. Cold: none (G1) | ADR 0006 |

## 6. Gaps and accepted risks

- **G1. No seccomp on cold runs.** The pool passes `-sandbox on,...` to QEMU; `qemu_command`'s
  cold path doesn't. A QEMU escape on a cold run gets the user's full syscall surface. A fix
  is small (the same flag on host QEMU), and should land before AOT is the default.
- **G2. One uid for every pool slot** (M2 review, gap 1). A QEMU escape in one slot reaches
  the pool's user, its other slots' disks and the pool's socket. Per-slot uids or user
  namespaces are listed for M3.
- **G3. No grant may cover WasmBox's own state, but nothing enforces it.** A `:rw` grant over
  the pool's directory, a kernel or a future AOT cache would let the module write it through
  copy-back. ADR 0009 decision 4 refuses such grants; not built.
- **G4. W^X on heap memory rests on an assertion** (M1 review, gap 1). Assertions stay on in
  every kernel; an upstream report is on hold (Erika).
- **G5. QEMU and the host kernel are not pinned by WasmBox.** They come from Ubuntu's
  updates. Results record QEMU's version.
- **G6. Side channels and speculation.** Concurrent runs share the Pi's cores and caches.
  WasmBox relies on the host kernel's and firmware's mitigations (for KVM guests on the A72)
  and hasn't assessed them. With the interpreter, the module has only WASI's clocks; with AOT,
  the virtual counter.
- **G7. `sock_recv`/`sock_send` buffers** (ADR 0007, accepted): a module can make the guest
  allocate up to 4 GiB per call. It stays inside the VM; `--cpu-ms` and `--timeout` bound it.
- **G8. The result of an AOT run is only as honest as the module** (§4). Status and output
  come from the guest, which the module controls at EL1. The caller must treat them as the
  module's claim, as it already must treat everything the module prints.

## 7. What would change this model

- **AOT as the default** (#123): §4 applies to every run, and G1 to G3 should be closed first.
- **A remote client of the pool**, or disks built by anyone but the user: same-uid trust (§3)
  no longer covers the disk's writer. That needs a MAC on the input disk (ADR 0009,
  Alternatives).
- **Snapshots** (ADR 0006 option A): a restored guest would share state between runs.
- **Any new device** in the guest: new L3 surface.
