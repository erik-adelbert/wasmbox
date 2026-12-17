# ADR 0007: WASI capability grants: an import allowlist, and directories copied in and out

- Status: accepted (Erika, 2026-12-17)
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
- **They don't check that the fd is a socket.** `sock_recv` needs only the fd's read right,
  `sock_send` its write right, `sock_shutdown` none (`posix.c`). On stdio they call musl's
  `recvfrom`, `send` and `shutdown`.
- **The kernel implements no socket syscall.** It has no `uk_syscall_r_socket`, `sendto`,
  `recvfrom`, `shutdown`, `accept4` or the like, so each call fails with ENOSYS. Nothing a
  module may import creates a socket.
- **Tests.** One test checks the kernel's symbols. Another calls the four functions on fds 0 to
  15 and expects every call to fail.
- **Accepted risk.** `sock_recv` and `sock_send` allocate a buffer the size of the iovecs'
  total before they look at the fd (`libc_wasi_wrapper.c`). Iovecs may overlap, so a module can
  ask for up to 4 GiB per call. The allocation comes from guest RAM: it fails with ENOMEM, or
  briefly takes what's left. It stays inside the VM, `--cpu-ms` and `--timeout` bound the time,
  but `--fuel` doesn't. Refusing the two would mean checking that wasi-libc programs never call
  them; revisit if this matters.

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
  - **Extraction checks types too.** `ukcpio` creates symlinks from `S_IFLNK` entries
    (`cpio.c`), so the guest refuses any entry that isn't a regular file or a directory, even
    though the host never writes one.
  - **Read-only grants.** vfscore can't remount, so `MNT_RDONLY` can only be set by `mount()`.
    Once a read-only grant is extracted, the guest sets the flag on that grant's `struct mount`
    and clears the write bits of its root vnode, as `mount()` does (`mount.c`). It finds the
    mount through an fd on the grant's root (`vfscore_get_file`, exported), and checks that the
    dentry is that mount's root; `vfs_findroot` isn't exported.
    - **What vfscore covers.** It then returns `EROFS` on open for write, create, unlink,
      rename, mkdir, chmod and utimes (`vnode.c` `vn_access`, `syscalls.c`).
    - **What it doesn't.** `truncate` and `ftruncate` have no read-only check. WASI reaches them
      only through `fd_filestat_set_size`, and WAMR opens the file for writing first
      (`posix.c`), which `vn_access` refuses. The tests cover `fd_filestat_set_size` and
      `path_open` with truncate.
    - **Two layers.** WAMR's rights refuse a write on an fd opened for reading (ENOTCAPABLE)
      before vfscore sees it. The tests open for writing with only the rights a write needs,
      so the refusal they see (EROFS) is the mount's.
    - **Defence in depth.** A read-only grant is never copied out, so even a bypass inside the
      guest can't reach the host.
- **Path escapes.** WAMR's sandboxed path resolution (`posix.c` `path_get`) keeps lookups under
  the preopen: `..` past the root, absolute paths and symlinks that point out are refused.
  - **A caveat.** `path_get` works in user space on top of `openat`. On vfscore, `openat` joins
    the directory's path and the name as strings (`main.c`, `taskat_conv`); it doesn't look the
    name up relative to the directory. So the tests also cover a directory fd held across a
    rename, and symlinks in the middle of a path.
  - **A bug there, patched.** The join left out the `/` before a name starting with `.`, so
    `sub/.env` opened `sub.env`, a sibling (within the grant, which ends in `/`, so never an
    escape). `unikernel/patches/unikraft-vfscore-path-conv.patch` adds it, leaving `.` and
    `..` as they were; `test_run.py` checks a dotfile against a decoy. The same patch fixes the
    length check before the join, which was one byte short (a path one byte too long wrote its
    NUL past the buffer).
  - **If an escape got past it.** It would reach only the guest's own filesystem: `/dev`,
    `/tmp` and the other grants, never the host. Step 2 lists what `/dev` holds, and tests that
    a module can't open it: the run disks must not be reachable, or a module could forge its
    result.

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
- **As built (#62).**
  - **The swap.** Two renames, not one atomic step (POSIX has none for directories; Linux's
    `renameat2(RENAME_EXCHANGE)` and macOS's `renamex_np` would do, later). If the host dies
    between them, the grant's path is missing and a `.NAME.wasmbox-old-*` sibling holds it as it
    was. The grant's parent must be writable, for the staging directory.
  - **What comes back.** Files 0644 or 0755 (the exec bit), directories 0755, no times: as
    copy-in. The swap also drops changes made on the host to the directory during the run.
  - **The exit status.** A `:rw` grant not written back after an exit (over the budget, refused,
    or the guest couldn't read it back) makes `wasmbox` exit 126, so that a caller going by the
    exit status can't miss it; the JSON keeps the module's code.
  - **Guest limits.** The walk stops at 16384 entries and 64 directory levels (a skip record).
    It runs after the instance is freed (its linear memory and open fds), through a static
    buffer; a grant that filled the guest's RAM is over the budget anyway.
  - **Refused before the run.** A `:rw` grant overlapping another grant's host directory (equal,
    inside or holding it, by device and inode): one write-back would undo the other. A `:rw`
    grant whose parent isn't writable, that is a mount point, or whose name is over 200 bytes:
    it couldn't be swapped in. A `:rw` grant holding a mount (another filesystem): removing the
    old tree would empty it. Removal never crosses a filesystem boundary anyway: if a mount
    turns up under the old tree, it is left, and a warning names it.
  - **The swap and signals.** SIGINT, SIGTERM and SIGHUP are blocked around the two renames, so
    an interrupt can't leave the grant missing unnoticed; if putting it back fails, the error
    names where the old and new trees are.
  - **Not covered.** `proc_exit` while instantiating (a start function) is a refused run, not an
    exit: nothing comes back. A host process killed outright (SIGKILL) during copy-back leaves a
    `.NAME.wasmbox-new-*` directory, or, between the renames, `-old-` as above. A grant that is
    some shell's working directory leaves that shell in the removed old tree. Ownership, ACLs
    and extended attributes aren't kept. On macOS, names that collide by case or Unicode
    normalisation are refused (the grant isn't written back).
  - **Links.** `path_symlink` and `path_link` are allowed (section 1), and a symlink in a `:rw`
    grant could reach past the preopen (WAMR checks only targets that exist; vfscore's open with
    `O_CREAT` follows it). The kernel has no `symlinkat` or `linkat`, so both are ENOSYS;
    `test_grants` pins that. A kernel that adds them must first take them off the allowlist.
  - **Guest RAM.** A `:rw` grant adds 3 x `--dir-out-max`: a growing file's buffer is
    reallocated, so a file briefly needs two.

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
