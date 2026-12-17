# ADR 0007: WASI capability grants: an import allowlist, and directories copied in and out

- Status: proposed
- Date: 2026-12-17
- Deciders: Erika
- Evidence: WAMR 2.4.6 and Unikraft 0.21 sources (cited below). Tests come with each step (#42).

## Context

M2 asks for "a WASI preview1 subset with explicit capability grants (preopened dirs, no network
by default)" (#42). Today a run gets no preopens, so a module has no files beyond stdio. Two
problems remain.

- **WAMR's WASI is wider than preview1, and it can't be switched off.** `libc_wasi_wrapper.c`
  registers 94 functions under `wasi_snapshot_preview1`. Besides preview1's 42 non-socket
  functions and its four socket functions (`sock_accept`, `sock_recv`, `sock_send`,
  `sock_shutdown`), it adds WAMR's socket extension: `sock_open`, `sock_connect`, `sock_bind`,
  `sock_addr_resolve` and 44 more. No build flag in 2.4.6 leaves them out. Today they fail,
  because the kernel has no network stack and QEMU runs with `-nic none`. The guarantee should
  not rest on that alone.
- **Granting a host directory means giving a hostile guest some access to the host's
  filesystem.** Erika chose copy in, copy out (2026-12-17): the guest never touches the host
  filesystem live, and nothing new is exposed in QEMU. The rejected alternative was virtio-9p,
  where the guest talks directly to QEMU's 9p server on the host. That server has had
  path-escape and memory-safety CVEs.

## Decision

### 1. An import allowlist, checked at load

The guest refuses a module that imports anything outside an allowlist, and names the import in
the refusal (status `refused`, kind 3). The allowlist is preview1 less `proc_raise`: 41
non-socket functions, plus preview1's four socket functions. Refused:
- **WAMR's socket extension:** all 48 functions (`sock_open`, `sock_connect`, `sock_bind`,
  `sock_listen`, `sock_addr_resolve`, …), the only way to create a socket.
- **`proc_raise`.**
- **`wasi_unstable`:** the same functions under the pre-preview1 name, which WAMR registers too.
- **Any other module name.** WAMR accepts an unlinked import and traps only when it is called,
  with an exception text that carries names the module chose.

Preview1's `sock_accept`, `sock_recv`, `sock_send` and `sock_shutdown` stay allowed because
wasi-libc imports `sock_recv` into ordinary C programs (seen in `heapoom` and `mem_limit`).
They act only on a socket fd, and a module can't have one. No socket is preopened, and nothing
it may import creates one. A test calls each of them on every fd a module can have and expects
an error.

`unikernel/README.md` gets the table of supported and refused functions. Every refusal has a
test in `tests/security/wasi/`.

### 2. `--dir HOST:GUEST[:ro|:rw]`, copied in

- **Grants.** Each `--dir` grants one host directory at the absolute guest path `GUEST`. It is
  read-only unless `:rw` is given. There are at most 8 grants, and guest paths may not nest.
- **The host packs each grant.** It writes a CPIO (newc) archive per grant into a new input-disk
  region, type 5 `tree` (`io-format.md`). The region holds a small table (guest path, mode,
  offset and length of each archive), then the archives.
  - **Contents.** Only regular files and directories go in. A symlink, device, socket or FIFO
    in a grant is refused with a usage error that names it, rather than being silently
    skipped. The host never follows a symlink, so a grant can't pull in files from outside its
    directory.
  - **Size.** A total size cap (`--dir-max`, default 64 MiB) bounds it, and the guest's RAM
    grows by twice the tree's size: the archive and the unpacked files coexist during
    extraction.
- **The guest unpacks each grant into its own ramfs mount** at `/grants/N`, then preopens it as
  `GUEST` (WAMR `map_dir_list`, `GUEST::/grants/N`).
  - **Extraction.** The guest checks every archive name before extracting it: relative, no
    `..`, no empty component. It uses Unikraft's `ukcpio` only for archives the host built.
  - **Read-only grants.** Once extracted, a read-only grant's mount is flipped to `MNT_RDONLY`.
    vfscore then returns `EROFS` for every write path: open for write, create, unlink, rename,
    mkdir, chmod and utimes (`vnode.c` `vn_access`, `syscalls.c`). As defence in depth, a
    read-only grant is never copied out, so even a bypass inside the guest can't reach the host.
- **Path escapes.** WAMR's sandboxed path resolution (`posix.c` `path_get`) keeps lookups under
  the preopen: `..` past the root, absolute paths and symlinks that point out are refused. An
  escape it missed would reach only the guest's own ramfs: `/dev`, `/tmp` and the other grants,
  never the host. The tests check both layers.

### 3. Copy out, for `:rw` grants

- **The guest writes the changes back.** After the module ends, the guest writes each `:rw`
  grant back as a newc archive, in an output-disk record of type 4 `tree`. It is written after
  the stdout and stderr records and before the status record.
- **Size.** The archive has its own cap, `--dir-out-max` (default `--dir-max`), separate from
  `--max-output`. Over the cap, the grant is not written back, and the JSON result says so.
- **The host treats the archive as hostile.** It checks every name (relative, no `..`, no
  absolute path, no empty component) and every type (regular file or directory only; a symlink
  is refused), with size caps on each file and on the total. It extracts into a fresh staging
  directory, never into the grant itself. Only then does it replace the grant's contents with
  the staging tree, so that files the module deleted are deleted on the host too.
- **When it happens.** Copy-out runs only when the module exits (status `exit`, any code). After
  a trap, a limit or a crash, the host directory is left untouched. A module stopped halfway
  must not leave a half-written tree.

This step lands in a separate PR (and issue) after steps 1 and 2.

## Consequences

- **A copy per run.** Large grants cost boot time and guest RAM. `--dir-max` bounds both, and
  #43 measures the cost.
- **No live sharing.** Two runs never see each other's writes until a run ends and its grant
  is written back. That fits one-shot agent runs.
- **No network, by construction.** There's no network stack in the kernel, no NIC in QEMU, and
  no socket import gets past the loader. Granting network access would take a new ADR.

## Revisit

- If copy-in time dominates cold start for realistic grants (#43).
- If a use case needs live sharing or network access.
