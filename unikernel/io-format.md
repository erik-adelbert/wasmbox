# Run I/O disk format (ADR 0004)

A run uses two raw disks, attached as virtio-blk devices:
- the **input disk**, written by the host and attached read-only;
- the **output disk**, zeroed by the host and written by the guest.

All integers are little-endian. Sectors are 512 bytes. Both disk sizes are multiples of 512.

The guest finds the input disk by its magic and the read-only flag, and the output disk as the
one writable disk. It never relies on device order: QEMU's `virt` machine enumerates them in
reverse. Any other combination is refused.

## Input disk

```
offset 0   magic       8 bytes  "WBXIN\0\0\1"
       8   version     u32      1, or 2 with the run's parameters, or 3: 2 plus the AOT mark (below)
      12   count       u32      number of regions, 1..8
      16   disk_size   u64      the device's size in bytes; must equal it
      24   reserved    40 bytes zero
      64   regions     count × 24 bytes:
                         type    u32   1 argv, 2 env, 3 stdin, 4 module, 5 tree
                         flags   u32   0
                         offset  u64   multiple of 512, >= 512
                         length  u64
           (then zero up to byte 512)
```

**Version 2** adds the run's parameters after the region table, which ends by byte 256:

```
offset 256 tag         16 bytes  1..16 of [0-9a-f], then NUL padding
       272 memory      u64       bytes: a multiple of 64 KiB, 64 KiB..4 GiB
       280 out_cap     u64       bytes of output
       288 tree_cap    u64       copy-out budget for read-write grants; 0 none
       296 fuel        u32       instructions, 0..2^31-1; 0 no limit
       300 (zero up to byte 512)
```

In version 1 these bytes are zero, and the kernel command line gives the parameters:
- `-t` the tag;
- `-m` the memory;
- `-o` the output cap;
- `-T` the tree cap;
- `-f` the fuel.

In version 2 the header gives them, and the command line's values are ceilings (ADR 0006: a
pooled QEMU is started before its run is known):
- memory, the output cap and the tree cap may not exceed the command line's. A disk run needs
  `-m` in both versions. An absent `-T` is 0, and an absent `-o` sets no ceiling: the output
  disk's size bounds the output anyway;
- with `-f`, the header's fuel must be 1..`-f` (0, no limit, exceeds every limit);
- once the parameters are accepted, the header's tag replaces the command line's for every line
  the guest prints. A refusal before that (the header, a ceiling, a bad `-f` or `-m`) carries
  the command line's tag.

`wasmbox run` writes version 2 with the same values on both. A fuel limit still needs the fuel
kernel.

**Version 3** is the AOT mark (ADR 0009 decision 3): version 2's parameter block, then

```
offset 300 aot         u32       1: the module region holds an `.aot`, not wasm
       304 (zero up to byte 512)
```

with the same rules as version 2, and two more: `aot` is 1, and `fuel` is 0 (WAMR meters only
the interpreter). The product and fuel kernels refuse it as an unsupported version, so they
fail closed. The aot kernel takes version 3 and nothing older (#146), an `.aot` module only,
no `-f` on its command line, and never boots without the two disks. The product CLI
will write it only for AOT runs (#148, #151); until then only tests write it. A crafted
version 3 disk goes through the test launcher (`unikernel/tests/wasmbox-test --input-disk`),
which boots it only on a kernel that refuses it or a test kernel, never on the aot kernel
(ADR 0009 decision 4). With the aot kernel taking only version 3, no crafted disk runs native
code on it: an unmarked one is refused by the kernel, a marked one by the launcher. Tests and
benches boot crafted marked disks on `aottest`, the aot kernel's code built apart.

The guest refuses a disk that breaks any of these rules, and its status record then says so
(kind 3).

**Regions:**
- **Bounds:** each region lies inside the disk, checked without overflow as
  `length <= disk_size && offset <= disk_size - length`.
- **Uniqueness:** each type appears at most once; `module` and `argv` are required.
- **Sizes:** argv and env are at most 64 KiB each, and the module is smaller than 4 GiB.
- **Placement:** regions start on a sector boundary after the header sector, in table order, each
  at or after the end of the previous one. An empty region may share its offset with the next.

**Contents:**
- **argv:** non-empty, a sequence of NUL-terminated strings, `argv[0]` first. The guest copies it
  into RAM.
- **env:** NUL-terminated `NAME=value` strings, where `NAME` is non-empty. The guest copies it into
  RAM.
- **stdin:** read from the disk as the module reads it, never copied whole into RAM.
- **module:** the `.wasm` binary, copied into RAM.
- **tree:** directory grants (ADR 0007, `--dir`), at most 1 GiB, copied into RAM. Checked whole
  before anything is extracted:

  ```
  offset 0   count       u32      grants, 1..8
         4   reserved    u32      0
         8   entries     count x 16 bytes:
                           flags        u32   0 read-only (1 read-write: refused until
                                              ADR 0007 step 3; other bits reserved)
                           path_len     u32   1..255
                           archive_len  u64   a multiple of 4
             paths       the guest paths, path_len bytes each, then zero padding to 8
             archives    one newc CPIO archive per grant, in order
  ```

  The lengths add up to the region's length exactly.
  - **Guest paths:** absolute and normalised (no empty, `.` or `..` component, no trailing
    `/` except `/` itself), printable ASCII without `:` or space. No path equals or lies under
    another.
  - **Archives:** newc entries (`070701`, hex fields), each name relative with no empty, `.` or
    `..` component; regular files and directories only (mode bits within 0777), `nlink` 1, no
    data for a directory, everything within the archive; the `TRAILER!!!` entry ends it exactly.
    The host writes each directory before what it holds, and each name once; the guest doesn't
    check either (a missing parent fails extraction, which refuses the run; a repeated name
    stays inside the grant).
  - **In the guest:** grant N is extracted into its own ramfs at `/grants/N` and preopened at its
    guest path, as WASI fd 3 + N. A read-only grant's mount is then read-only.

## Output disk

The **cap** on output is the disk size minus 16. The last 16 bytes are reserved for the status
record. `make_output` creates the smallest disk whose cap is at least the requested number of
bytes, so the cap can exceed the request by up to 511 bytes. The host trims what it returns to
the requested cap.

The disk holds a sequence of records from offset 0. Each is an 8-byte header followed by
`length` bytes:

```
type    u8    0 end (the disk is zeroed), 1 stdout, 2 stderr, 3 status, 4 tree
flags   u8    0 for stdout and stderr; status: bit 0 = output was truncated;
              tree: bits 0-6 the grant's index, bit 7 skip
zero    u16   0
length  u32   stdout and stderr: >= 1, and at most 2^30 (larger writes become several records)
```

**stdout and stderr records:**
- **Order:** they appear in the order the module wrote, so the two streams interleave as they
  happened.
- **The cap:** they end at or before the cap. When a write doesn't fit, the guest writes what fits
  (if a record with at least one byte fits), drops all further output, and sets the truncated flag
  in the status record. Writing as much as fits stops at the cap, and the 16 reserved bytes always
  hold the status record.
- **Durability:** the guest writes each record as the module writes, so output from before a
  timeout kill survives. virtio-blk writes whole sectors, so the guest keeps the last partial
  sector in RAM and rewrites it with each record: every module write costs at least one virtio
  request.
- **Torn writes:** the guest writes each record with its type byte 0, then rewrites the sector
  that holds the header with the real type. A record torn by a kill therefore reads as the end of
  the log.

**Tree records** (`:rw` grants, ADR 0007 section 3, #62):
- **When:** only after the module exited (status kind 1), between its last output record and the
  status record. A run stopped any other way has none, and a guest killed while writing them
  leaves no status record: the host then changes nothing.
- **Content:** a grant's records, in order, hold one newc archive, written as io-format's tree
  region archives are (relative names, files and directories, `nlink` 1, a directory before what
  it holds), in records of exactly 256 KiB but a grant's last. The host refuses a record after a
  grant's short one, and stdout and stderr records past `-o`: the disk's copy-out room is only
  for tree records.
- **Skip record:** flags = index | 0x80, length 16: `reason u32` (1 over the budget, 2 the guest
  couldn't read the grant back), `errno u32`, `size u64` (the archive's bytes; for reason 1, what
  it would have taken). It voids the grant's records before it.
- **The budget:** `-T BYTES` on the kernel command line, `--dir-out-max` (default `--dir-max`),
  shared by all `:rw` grants in order: a grant whose archive doesn't fit in what is left gets a
  skip record. The guest also gives up (reason 2) past 16384 entries or 64 directory levels.
- **Room:** tree records aren't bound by the output cap (`-o`): the host makes the disk larger by
  the budget, plus a header per 256 KiB and two per grant, plus a skip record per grant.
- **The host** treats the archive as hostile: it checks every entry while extracting into a
  fresh directory beside the grant (`.NAME.wasmbox-new-*`): names (relative, plain components
  of at most 255 bytes, none twice, each under an earlier directory), types (files and
  directories only, modes within 0777, `nlink` 1), at most 16384 entries and `--dir-out-max`
  bytes, nothing after the trailer. Then it renames the grant aside (`.NAME.wasmbox-old-*`),
  renames the new tree into place, and removes the old one. The two renames aren't one atomic
  step: if the host dies between them, the grant's path is missing and the `-old-` directory
  holds it as it was.

**The status record** comes last: type 3, length 8.
- `code` and `kind` are u32:
  - kind 1: the module exited, and `code` is its exit code, a u32 (WASI exit codes are
    unsigned);
  - kind 2: it trapped, and `code` is 0;
  - kind 3: WasmBox refused or failed to load it, and `code` is 0;
  - kind 4: the module ran out of fuel (its instruction limit), and `code` is 0;
  - kind 5: the module wrote past the output cap and was stopped (#41), and `code` is 0. Its
    output up to the cap is in the log, and the truncated flag is set.
- The host ignores anything after it.

## Trust

- **The output disk is written by the guest, which may be compromised.** The host parser
  (`host/wbio.py`, `parse_output`) treats it as hostile:
  - it reads at most the disk size it created;
  - it checks every length against what remains before the reserve;
  - its memory stays within a small constant of the disk size;
  - it reports anything malformed, and a missing status record, as "no status" (a crash or
    timeout), with the output found up to that point.
- **The input disk is written by the host,** but it carries the attacker's module, and the guest
  parses it with the same strictness. `host/wbio.py`'s `check_input` is the reference for the
  rules above.
