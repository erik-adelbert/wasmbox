#!/usr/bin/env bash
# ADR 0004 probe: the module's stdin over the PL011 serial port (QEMU -serial stdio, no mux).
# Usage: serial.sh KERNEL INITRD < input > output   (TCG in the pinned build image)
set -euo pipefail
k="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; i="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
here="$(cd "$(dirname "$0")/../../../unikernel" && pwd)"
img="wasmbox-unikernel:$(git -C "$here" hash-object Dockerfile | cut -c1-12)"
exec docker run --rm -i -v "$(dirname "$k")":"$(dirname "$k")":ro -v "$(dirname "$i")":"$(dirname "$i")":ro "$img" \
  timeout 120 qemu-system-aarch64 -machine virt,gic-version=2 -cpu cortex-a72 -accel tcg -m 256M \
  -display none -monitor none -serial stdio -no-reboot -nic none -kernel "$k" -initrd "$i" \
  -append "wasmbox vfs.fstab=[ \"none:/:ramfs\" \"initrd0:/:extract\" \"none:/dev:devfs\" ] -- -t 0123456789abcdef /echo.wasm"
