# M2 I/O transport probes (ADR 0004, #37)

Functional probes, under QEMU TCG in the pinned build image (`unikernel/Dockerfile`), with
`-machine virt -cpu cortex-a72` and the pinned Unikraft 0.21.0 (`7351f8b5`). They answer "does it
work, and what does it add"; they make **no performance claims** (performance comes from the Pi).
Sizes are of the stripped `wasmbox_qemu-arm64` kernel.

Each probe is a scratch copy of `unikernel/` with a config fragment appended to `defconfig`,
built with `WASMBOX_WORK=<scratch> bash unikernel/build.sh product`. Nothing here changes the
product build.

| Probe | Files | Kernel size |
|---|---|---|
| baseline (product, M1) | none | 1,548,048 B |
| serial stdin | `echo.c`, `serial.sh` | 1,548,048 B (no change) |
| virtio-9p | `9p.config`, `9p-main.patch`, `echo.c` | 1,614,608 B (+66,560) |
| virtio-blk | `blk.config`, `blkprobe.c` (replaces `app/main.c`) | 1,593,808 B (+45,760) |

## 1. Serial console (PL011), as configured today

`echo.c` copies stdin to stdout and reports the byte count on stderr. `serial.sh` pipes the
host's stdin into the guest's serial port (`-serial stdio`, no monitor mux).

```
$ printf 'hello stdin\n' | serial.sh KERNEL echo.cpio
echo: 0 bytes, read returned 0
```

- **stdin is empty**: the product config gives the module EOF at once (`posix-tty` stdin = null).
- **Output is not binary-safe**: every `\n` leaves as `\r\n` (`posix-tty/serial.c`, the TODO at
  line 53).
- Unikraft's serial stdin option (`LIBPOSIX_TTY_STDIN_SERIAL`) is a terminal: canonical mode with
  echo (`SERIAL_TERMIOS_LFLAGS (ICANON|ECHO)`), `\r` rewritten to `\n` on input. There is no EOF
  except by convention, and stdout and stderr share the one port.
- So the serial port can carry I/O only with our own framing driver in place of `posix-tty`'s,
  and then every byte is one access to the PL011 data register, which is emulated MMIO: under KVM,
  one VM exit per byte (no DMA). That is fine for a control byte, slow for megabytes.

## 2. virtio-9p shared directory

Guest: `9p.config`, mount table `"io:/io:9pfs"` on the command line, a `/io` directory in the
initrd, and `9p-main.patch` (the module's stdin, stdout and stderr opened on `/io` and passed to
WAMR with `wasm_runtime_set_wasi_args_ex`). Host: `-fsdev local,id=io,path=DIR,security_model=none
-device virtio-9p-device,fsdev=io,mount_tag=io`.

Input `stdin`: 256 byte values × 4096, then `tail\r\n\x04end` (1,048,586 bytes).

```
wamr[…]: probe fds 3 4 5
wamr[…]: /echo.wasm exited with 0
$ cmp share/stdin share/stdout && echo BYTE-IDENTICAL
BYTE-IDENTICAL
$ cat share/stderr
echo: 1048586 bytes, read returned 0
```

- **Works**: binary-safe, stdout and stderr separate, EOF clean.
- **The guest then crashes at shutdown**, in Unikraft's 9p client: `uk_free` from
  `_fid_mgmt_cleanup` (`lib/uk9p/9pdev.c:122`), every run. The output is already on the host, but
  the run looks like a guest crash (status 125) until that is fixed or worked around.
- Without the `/io` directory in the initrd, boot stops in `vfscore_automount`.
- Host side: QEMU becomes a file server that parses the guest's 9P messages and resolves paths on
  the host file system.

## 3. virtio-blk raw disks

`blkprobe.c` replaces `app/main.c`: no file system, raw sectors through `ukblkdev`. Host: two raw
images, `-drive file=in.img,if=none,id=in,format=raw,readonly=on -device virtio-blk-device,drive=in`
and the same for `out.img` without `readonly`. `in.img` is 1 MiB of random bytes; `out.img` 1 MiB
of zeros.

```
blkprobe: 2 block devices
blkprobe: in[0..8] c29757aff24c7b9a ss 512 chunk 64
blkprobe: in 1048576 bytes mode 0 (0 = read-only) fnv1a 7bd83e00df2866a2
blkprobe: out 1048576 bytes written
host  fnv1a 7bd83e00df2866a2          (same hash, computed on the host)
in.img: OK                            (sha256 unchanged)
host  out.img pattern OK 1048576      (every byte as the guest wrote it)
```

- **Works both ways**, binary-safe, sizes exact.
- **Gotchas found on the way** (each cost a failed run):
  - QEMU's `virt` machine enumerates virtio-mmio devices **in reverse order**: device 0 was the
    output disk. Identify disks by their read-only flag (or a header), never by index.
  - `uk_blkdev_sync_io` waits on a semaphore that only a queue event callback releases; with no
    callback it hangs forever. The probe submits and polls `uk_blkdev_queue_finish_reqs`.
  - A write to the read-only disk makes the guest go silent (no output after it, QEMU exits 0).
    The image on the host is unchanged (sha256 OK), so QEMU enforces read-only; the guest-side
    behaviour needs fixing before production (the guest should never issue that write).
- Host side: QEMU's block layer on a raw file, bounded by the image size. No path resolution.

## 4. Not probed, and why

- **virtio-vsock and virtio-console**: no driver in Unikraft 0.21 (`drivers/virtio/` has 9p, blk,
  fs, net only).
- **virtio-net**: contradicts "no network by default"; it would add a network stack to the guest.
- **virtio-fs**: needs a `virtiofsd` daemon per guest on the host: one more process, and the same
  kind of file server as 9p.
