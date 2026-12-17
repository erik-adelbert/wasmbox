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
       8   version     u32      1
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
type    u8    0 end (the disk is zeroed), 1 stdout, 2 stderr, 3 status
flags   u8    0 for stdout and stderr; status: bit 0 = output was truncated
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
