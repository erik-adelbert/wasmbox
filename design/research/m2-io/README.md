# M2 I/O transport probes (ADR 0004, #37)

Functional probes, under QEMU TCG in the pinned build image (`unikernel/Dockerfile`), with
`-machine virt -cpu cortex-a72` and the pinned Unikraft 0.21.0 (`7351f8b5`). They answer two
questions: does it work, and what does it add? They make **no performance claims**; performance
numbers come from the Pi.

**Reproduce:** `design/research/m2-io/probe.sh [serial|9p|blk|blk-noro]`.
- It builds each probe kernel from a scratch copy of `unikernel/`: the config fragment is appended
  to `defconfig`, the probe's `main.c` or patch is applied, and `build.sh product` runs. That's
  about 1.8 GB of scratch space per build.
- It builds `echo.wasm` with the image's wasi-sdk at `-O2` and packs it into an initrd with `/dev`,
  `/tmp` and `/io`.
- It generates the inputs and checks the results on the host (FNV-1a, sha256, byte pattern).

The full QEMU command lines are in the script. Its last output is `probe-output.txt`. Nothing here
changes the product build.

| Probe | Files | Kernel size |
|---|---|---|
| baseline (product, M1) | none | 1,548,048 B |
| `serial` | `echo.c` (and `serial.sh`, the same run by hand) | 1,548,048 B (no change) |
| `9p` | `9p.config`, `9p-main.patch`, `echo.c` | 1,614,608 B (+66,560) |
| `blk` | `blk.config`, `blkprobe.c` (replaces `app/main.c`) | 1,593,808 B (+45,760) |
| `blk-noro` | as `blk`, plus `blk-no-ro-check.patch` on Unikraft | 1,593,808 B |

## 1. Serial console (PL011), as configured today

`echo.c` copies stdin to stdout and reports the byte count on stderr. The host pipes
`hello stdin\n` into the guest's serial port (`-serial stdio`, no monitor mux).

Result: `echo: 0 bytes, read returned 0`.

- **stdin is empty.** The product config gives the module EOF at once (`posix-tty` stdin = null).
- **Output is not binary-safe.** Every `\n` leaves as `\r\n` (`lib/posix-tty/serial.c`, the TODO
  near line 53). Seen in the raw output; the probe strips it.
- **Unikraft's serial stdin option is a terminal.** `LIBPOSIX_TTY_STDIN_SERIAL` runs in canonical
  mode with echo (`SERIAL_TERMIOS_LFLAGS (ICANON|ECHO)`), and rewrites `\r` to `\n`. There is no
  EOF except by convention, and stdout and stderr share the one port.
- **Not probed: a raw byte channel over the UART** (our own PL011 polling or driver in place of
  `posix-tty`'s). By reasoning, not measured: the PL011 is emulated MMIO with no DMA. Under KVM,
  each data-register access should trap to QEMU, which is fine for a control byte and slow for
  megabytes.

## 2. virtio-9p shared directory

**Setup:**
- **Guest:** `9p.config`; the mount table entry `"io:/io:9pfs"` on the command line; a `/io`
  directory in the initrd (without it, boot stops in `vfscore_automount`); and `9p-main.patch`. The
  patch opens the module's stdin, stdout and stderr on `/io`, passes them to WAMR with
  `wasm_runtime_set_wasi_args_ex`, and never closes them.
- **Host:** `-fsdev local,id=io,path=DIR,security_model=none -device
  virtio-9p-device,fsdev=io,mount_tag=io`.
- **Input:** `stdin` holds the 256 byte values × 4096, then `tail\r\n\x04end` (1,048,586 bytes).

**Results:**
- **Works:** stdout is byte-identical to stdin, stderr is separate, and EOF is clean.
- **Assertion at shutdown, every run:** `uk_list_empty(&fid_mgmt->fid_active_list)` at
  `lib/uk9p/9pdev.c:118`. Files are still open when the share is unmounted. The probe never closes
  its three descriptors, so this may be the probe's fault. It was not chased further, because 9p
  is set aside for host-side reasons (ADR 0004). The output is already on the host when it fires,
  but the run ends as a guest crash.
- **Host side:** QEMU becomes a file server. It parses the guest's 9P messages and resolves paths
  on the host file system.

## 3. virtio-blk raw disks

`blkprobe.c` replaces `app/main.c`: no file system, raw sectors through `ukblkdev`. It:
- reads every sector of the read-only disk and hashes it (FNV-1a);
- writes a byte pattern over the other disk;
- last, tries to write sector 0 of the read-only disk.

Host: `in.img` holds 1 MiB of random bytes and is attached with
`-drive …,format=raw,readonly=on -device virtio-blk-device`. `out.img` holds 1 MiB of zeros and is
attached the same way without `readonly`.

**Results:**
- **Works both ways, binary-safe, sizes exact.** The guest's hash equals the host's, every output
  byte is as written, and `in.img`'s sha256 is unchanged.
- **The read-only write, with Unikraft's driver as is:** the driver refuses it before QEMU sees it
  (`virtio_blk.c:202`, `-EPERM`, logged as `Failed to enqueue descriptors into the ring: -1`). The
  guest gets -1 and carries on.
- **The same write with that check removed (`blk-noro`):** the request reaches QEMU, which fails
  it. The guest gets -1, carries on, and the image is unchanged. **QEMU's `readonly=on` holds
  against a guest that bypasses its own driver.** That is the check a compromised guest meets.
- **Gotchas:**
  - **Reversed device order.** QEMU's `virt` machine enumerates virtio-mmio devices in reverse
    order: device 0 was the output disk. Identify disks by a header or flag, never by index.
  - **`uk_blkdev_sync_io` hangs without a callback.** It waits on a semaphore that only a queue
    event callback releases (`lib/ukblkdev/blkdev.c:433-465`). The probe submits and polls
    `uk_blkdev_queue_finish_reqs` instead.
  - **A correction.** An earlier draft reported a "stall" after the read-only write. That was the
    host's `grep` going quiet on binary console bytes, not the guest; the script uses `grep -a`.
- **Host side:** QEMU's virtio-mmio and virtio-blk device models, which parse descriptor chains and
  request types (read, write, flush, discard, write-zeroes, get-id), on a raw file bounded by its
  size. No paths, no file server.

## 4. Not probed, and why

- **virtio-vsock and virtio-console**: no driver in Unikraft 0.21. `drivers/virtio/` has 9p, blk,
  fs and net only.
- **virtio-net**: contradicts "no network by default", and would add a network stack to the guest.
- **virtio-fs**: needs a `virtiofsd` daemon per guest on the host, one more process and the same
  kind of file server as 9p.
