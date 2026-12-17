# ADR 0004: How a run's inputs and outputs cross the VM boundary

- Status: proposed
- Date: 2026-12-17
- Deciders: Erika
- Evidence: `design/research/m2-io/` (#37): functional probes under TCG, no performance claims

## Context

M2's host CLI (#38) takes a module, argv, env, stdin, granted directories (#42) and limits, and
returns stdout, stderr and an exit status. M1 passes the module in a CPIO initrd and argv on the
kernel command line, and reads one merged stream from the serial console, framed by a random tag.
There is no stdin.

Later M2 steps shape the choice:
- **Pooling or snapshots (#44)**: inputs must be injectable after boot, into a guest that is
  already running or restored.
- **Output cap (#41)**: the host must be able to bound what it accepts.
- **Grants (#42)**: directories in, and possibly changed files out.

The threat model is that the module is hostile and may have compromised the guest. So everything
the guest sends to the host is untrusted, and every host component the guest can reach is attack
surface.

## Options

| | Serial (PL011) only | Per-run initrd + serial out | virtio-9p share | virtio-blk raw disks |
|---|---|---|---|---|
| Works today (probe) | **no**: stdin is null, output gets `\r\n`, one stream | inputs yes (M1); output as serial | **yes**: 1 MiB binary round trip, stderr separate | **yes**: 1 MiB read (hash equal), 1 MiB written |
| New QEMU device | none | none | virtio-9p + its file server | virtio-blk (×2) |
| What the guest reaches on the host | UART emulation | UART emulation | a file server that parses 9P and resolves host paths | the block layer on a raw file, bounded by its size |
| Guest kernel size | ±0; needs our own console framing driver | ±0 | +66.5 KB | +45.8 KB |
| Binary-safe, stdout ≠ stderr | only with our framing | only with our framing | yes | yes (our format) |
| Inputs after boot (#44) | yes, slowly | **no** | yes | yes: the guest waits for a go byte on serial, then reads |
| Bulk cost under KVM | one VM exit per byte (MMIO, no DMA) | boot-time only | DMA | DMA |
| Output cap (#41) | host counts bytes | host counts bytes | file sizes, checked after the run | **the output disk's size**: the guest can't write past it |
| Directories (#42) | no | copy-in only | native, read-write | copy-in/copy-out archive into ramfs |
| Known defects | | | Unikraft 9p client crashes at shutdown, every run | reversed device order; sync I/O needs a callback; a write to the read-only disk stalls the guest |

vsock and virtio-console have no Unikraft 0.21 driver. virtio-net contradicts "no network by
default". virtio-fs needs a `virtiofsd` per guest, which is the 9p file-server problem plus a
process. All four are excluded (research notes, §4).

## Decision (proposed)

**virtio-blk raw disks, plus the serial console for control and logs.**

- **Input disk, read-only.** It holds a header and a few length-prefixed regions:
  - argv, env and stdin;
  - the module;
  - optionally a directory archive (#42), unpacked into the guest's ramfs.

  The host writes it, and QEMU attaches it with `readonly=on`.
- **Output disk, a fixed size.** The guest writes a header, then the stdout and stderr regions:
  - the header holds the exit status, a trap or crash flag, and the length and truncation flag of
    each stream;
  - the regions are followed by an optional archive of changed files from read-write grants.

  The disk's size is the output cap. The host reads it after the guest has stopped.
- **Serial console:** boot log and diagnostics only, plus a "go" byte from host to guest for pooled
  guests (#44).
  - A pooled guest boots, waits for the byte, then reads the input disk.
  - The host writes the disk file before sending the byte.
  - The data is never in the stream the guest controls.
- **Identify disks by their header**, never by enumeration order. Use polled I/O, or a real event
  callback, never `uk_blkdev_sync_io` without a callback.

Why this option:
- **Smallest host surface:** sector reads and writes inside a fixed-size raw file, with no path
  resolution and no protocol parser in QEMU.
- **It supports #44**, unlike the initrd.
- **It enforces #41 by construction.**
- **No known Unikraft defect on its main path**, unlike 9p.

Its cost is that we own a small format at both ends.

## Consequences

- **We own two parsers.** The guest parses the input disk, which is trusted data coming in. The
  host parses the output disk, which is **untrusted**. The host parser must be strict and bounded:
  - lengths checked against the disk size;
  - no allocation sized by the guest;
  - no path in it is ever used as a host path.

  It goes on M3's fuzzing list.
- **Directory grants are copies, not live shares.** A granted directory is archived into the input
  disk and unpacked into ramfs, so it counts against the memory limit. Changes come back only
  through the output archive, and only for read-write grants. There is no live view of host files,
  which is also the safer semantics for agent code.
- **No streaming.** The host sees stdout and stderr only after the run ends. That's acceptable for
  batch runs. It's revisited only if a later milestone needs interactive sessions.
- **Fixes needed in the guest before #38 ships:**
  - pick disks by header;
  - poll I/O, or register a callback;
  - never write to the input disk.

  Each needs a test, and the read-only write needs one in `tests/security/` (a `harness` PR).
- **Boot cost:** probing two virtio-mmio devices adds boot work. #43 measures it on the Pi.
- **9p is not used.** If a later milestone needs live shares, it reopens this ADR with a fix for
  the shutdown crash and a review of QEMU's 9p server.

## Revisit when

- Unikraft gains a vsock or virtio-console driver. Either could replace the serial "go" byte, and
  would allow streaming.
- #44 shows that snapshots need inputs in a different place.
