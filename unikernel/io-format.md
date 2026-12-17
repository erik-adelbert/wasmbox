# Run I/O disk format (ADR 0004)

A run uses two raw disks, attached as virtio-blk devices:
- the **input disk**, written by the host and attached read-only;
- the **output disk**, zeroed by the host and written by the guest.

All integers are little-endian. Sectors are 512 bytes. Both disk sizes are multiples of 512.

The guest finds the input disk by its magic and the output disk as the other, writable one. It
never relies on device order: QEMU's `virt` machine enumerates them in reverse.

## Input disk

```
offset 0   magic       8 bytes  "WBXIN\0\0\1"
       8   version     u32      1
      12   count       u32      number of regions, 1..8
      16   disk_size   u64      size of the disk in bytes (multiple of 512)
      24   reserved    40 bytes zero
      64   regions     count × 24 bytes:
                         type    u32   1 argv, 2 env, 3 stdin, 4 module
                         flags   u32   0
                         offset  u64   multiple of 512, >= 512
                         length  u64   offset + length <= disk_size
```

- Each type appears at most once, and `module` is required.
- Regions start on a sector boundary after the header sector, in table order, each at or after
  the end of the previous one (an empty region may share its offset with the next).
- **argv** and **env** are sequences of NUL-terminated strings: `argv[0]` first, `NAME=value`
  for env. The guest copies them into RAM.
- **stdin** is read from the disk as the module reads it, never copied whole into RAM.
- **module** is the `.wasm` binary, copied into RAM.
- The guest refuses any header that breaks a rule above, and its status record then says so
  (kind 3).

## Output disk

A sequence of records from offset 0, each an 8-byte header followed by `length` bytes:

```
type    u8    0 end (the disk is zeroed), 1 stdout, 2 stderr, 3 status
flags   u8    bit 0: truncated (output beyond the cap was dropped after this record)
zero    u16   0
length  u32
```

- Records appear in the order the module wrote, so stdout and stderr interleave as they happened.
- The guest writes each record as the module writes, so output written before a timeout kill
  survives up to the last whole record.
- **The cap:** the last 16 bytes of the disk are reserved for the status record. stdout and
  stderr share the rest.
  - When a write doesn't fit, the guest writes what fits as a record flagged truncated, then
    drops all further output.
- **The status record** (type 3, length 8) is last:
  - `code` is an i32: the module's exit code (kind 1);
  - `kind` is a u32: 1 the module exited, 2 it trapped, 3 WasmBox refused or failed to load it.

## Trust

- **The output disk is written by the guest, which may be compromised.** The host parser
  (`host/wbio.py`, `parse_output`) treats it as hostile:
  - it reads at most the disk size it created;
  - it checks every length against what remains;
  - it never allocates a size taken from the disk;
  - it reports a missing or malformed status record as "no status" (a crash or timeout), with the
    output found up to that point.
- **The input disk is written by the host,** but it carries the attacker's module, and the guest
  parses it with the same strictness.
