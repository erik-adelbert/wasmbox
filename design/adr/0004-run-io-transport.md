# ADR 0004: How a run's inputs and outputs cross the VM boundary

- Status: proposed
- Date: 2026-12-17
- Deciders: Erika
- Evidence: `design/research/m2-io/` (#37). These are functional probes under TCG
  (`probe.sh`, `probe-output.txt`), with no performance claims.

## Context

M2's host CLI (#38) takes a module, argv, env, stdin, granted directories (#42) and limits, and
returns stdout, stderr and an exit status. M1 passes the module in a CPIO initrd and argv on the
kernel command line, and reads one merged stream from the serial console, framed by a random tag.
There is no stdin.

Later M2 steps shape the choice:
- **Pooling or snapshots (#44):** inputs must reach a guest that is already running or restored.
- **Output cap (#41):** combined stdout and stderr; output up to the cap must survive a timeout kill.
- **Grants (#42):** directories in, and possibly changed files out.

The threat model is that the module is hostile and may have compromised the guest. So everything
the guest sends to the host is untrusted, and every host component the guest can reach is attack
surface.

## Options

| | Serial (PL011) only | Per-run initrd + serial out | virtio-9p share | virtio-blk raw disks |
|---|---|---|---|---|
| Works today (probe) | **no**: stdin is null, output gets `\r\n`, one stream | inputs yes (M1); output as serial | **yes**: 1 MiB binary round trip, stderr separate | **yes**: 1 MiB read (hash equal), 1 MiB written |
| QEMU device models the guest reaches (beyond the UART all options keep) | none | none | virtio-mmio, virtio-9p and its file server | virtio-mmio, virtio-blk (×2) |
| What that host code does | | | parses 9P, resolves host paths | parses descriptor chains and request types, on a raw file bounded by its size |
| Guest kernel size | ±0, plus our own UART framing driver (not written) | ±0 | +66.5 KB | +45.8 KB |
| Binary-safe, stdout ≠ stderr | only with our framing | only with our framing | yes | yes (our format) |
| Inputs after boot (#44) | in principle; **not probed** | **no** | yes | yes, with a trigger (below) |
| Bulk transfer | per-byte MMIO (by reasoning: one trap per byte under KVM) | boot-time only | virtqueue | virtqueue |
| Output cap (#41) | host counts bytes | host counts bytes | file sizes, checked after the run | **the output disk's size**: the guest can't write past it |
| Directories (#42) | no | copy-in only | native, read-write | copy-in/copy-out archive |
| Probe findings | | | assertion at unmount, with files still open | reversed device order; sync I/O needs a callback |

vsock and virtio-console have no Unikraft 0.21 driver. virtio-net contradicts "no network by
default". virtio-fs needs a `virtiofsd` per guest. All four are excluded (research notes, §4).

## Decision (proposed)

**virtio-blk raw disks for data; the serial console for logs and, later, a trigger.**

- **Input disk, read-only (`readonly=on`).**
  - It holds a header (magic, version, region table) and length-prefixed regions:
    - argv and env;
    - stdin;
    - the module;
    - optionally a directory archive (#42).
  - The guest reads argv, env and the module into RAM. It also unpacks the archive into ramfs.
    The bytes count against the memory limit (#39).
  - stdin is read lazily from the disk, so a large stdin costs disk space, not RAM.
  - The host refuses an input larger than the disk. The probe shows that QEMU's `readonly=on`
    holds even when the guest bypasses its own driver's check.
- **Output disk, a fixed size; its size is the combined output cap (#41).**
  - The guest appends records as the module writes: stream id (stdout or stderr), length, bytes.
  - It ends with a final status record: exit code, trap or crash.
  - Output written before a timeout kill survives up to the last whole record.
  - The guest can't write past the disk.
- **Serial console:** the boot log and diagnostics, never data. For #44, a pooled guest waits for
  a trigger before it reads its input disk. **The trigger channel is not probed yet.** It needs our
  own PL011 polling (`posix-tty`'s serial stdin is a terminal), and #44 must prove it.
- **The host reads the output disk only after the QEMU process has exited**, never on a "done"
  message from the guest.
- **Identify disks by their header**, never by enumeration order. Use polled I/O or a registered
  event callback, never `uk_blkdev_sync_io` without one.
- **Pin a reduced device:**
  - `-nodefaults`;
  - virtio-blk with `discard=off,write-zeroes=off`, and `format=raw` on its drive;
  - the `virtio-*-device` (MMIO) transport;
  - no other devices besides the UART.

Why this option:
- **Smallest host surface of the working options:** device models on bounded raw files, with no
  file server, no path resolution and no network.
- **Inputs after boot**, which the initrd can't do.
- **The output cap holds by construction**, and the log format keeps the output up to a kill.

Its cost is that we own a small format at both ends.

## Consequences

- **The host's output parser handles untrusted data.** After a kill or a crash, the output disk is
  whatever the guest left: missing, truncated or crafted. The parser must:
  - walk records with every length checked against the disk size;
  - never allocate a size the guest chose;
  - never use anything in the output as a host path;
  - treat a missing or bad final record as "crash or timeout, partial output", never trust it.

  It goes on M3's fuzzing list, with the guest's archive unpacker.
- **The guest's input parsers aren't trusted-only either.** The module and the archive are
  attacker-influenced (names, sizes, symlinks). The unpacker in the guest needs the same
  strictness: no `..`, no absolute paths, no links out of the grant, sizes bounded by the memory
  limit. #42 decides the archive format (cpio or tar) and the symlink policy.
- **Directory grants are copies, not live shares.** Changes come back only through the output
  archive, and only for read-write grants.
- **No streaming.** The host sees output once QEMU has exited. Revisit if interactive sessions are
  ever needed.
- **Pooling and snapshots (#44) inherit these constraints:**
  - **Disk sizes are fixed when QEMU starts.** A pool's disks are sized for the largest allowed
    input and output, which sets the limits a pooled run can offer.
  - **The host rewrites each disk file in place (same inode), before the trigger.** A
    write-then-rename leaves QEMU on the old file. The output disk is zeroed first, so stale data
    can't read as a new run's output.
  - **Disk cache (untested):** whether the guest can read stale blocks after the host rewrites
    an image under a running QEMU depends on QEMU's cache mode. #44 tests it, starting with
    `cache=none`.
  - **No `savevm` snapshots (from QEMU's documentation, untested here):** internal snapshots need
    snapshot-capable (qcow2) writable disks. Raw disks mean snapshots through migration to a file
    (`-incoming`).
  - **Isolation:** a guest that ran a module is never reused.
- **Guest work before #38 ships:**
  - find disks by header;
  - poll I/O or register a callback;
  - the input disk is never written.

  Tests come with each; the read-only property (QEMU refusing a raw write) gets a test in
  `tests/security/` (a `harness` PR).
- **Boot cost:** probing two virtio-mmio devices adds boot work. #43 measures it on the Pi.
- **9p is not used.** If live shares are ever needed, that reopens this ADR, with the unmount
  assertion understood and QEMU's 9p server reviewed.

## Revisit when

- Unikraft gains a vsock or virtio-console driver. Either could replace the serial trigger, and
  would allow streaming.
- #44 shows that snapshots or the trigger need inputs elsewhere.
