#!/usr/bin/env bash
# Boots every M1 spike test module and checks its output. Used by native.sh (QEMU TCG, in the
# build container) and by CI on the Pi (KVM, on the runner host).
#
# Usage: boot-tests.sh <dir> tcg|kvm
#   <dir> holds build/wasmbox_qemu-arm64, build-tight/wasmbox_qemu-arm64 and rootfs.cpio
#   (native.sh's work dir). Logs go to <dir>/boot-<build>-<module>.log(.txt).
# Exit 0 only if every module behaves as expected.
set -euo pipefail

dir="${1:?usage: $0 <dir> tcg|kvm}"
case "${2:-}" in
  tcg) accel=(-machine virt -cpu cortex-a72) limit=300 ;;
  # The Pi 4 has a GICv2; -cpu host is the Pi's Cortex-A72.
  # A KVM boot takes seconds: a short per-boot limit keeps a hang inside the CI job timeout.
  kvm) accel=(-machine "virt,gic-version=2" -accel kvm -cpu host) limit=60 ;;
  *) echo "usage: $0 <dir> tcg|kvm" >&2; exit 2 ;;
esac
qemu-system-aarch64 --version | sed -n 1p

fail=0
expect() { # expect <kernel build> <module> <regex that must appear>...
  local kb="$1" k="$dir/$1/wasmbox_qemu-arm64" m="$2" log="$dir/boot-$1-$2.log" rc=0
  shift 2
  # The first word of the command line is argv[0] and is never parsed as a parameter.
  timeout "$limit" qemu-system-aarch64 "${accel[@]}" -m 256M -nographic -no-reboot \
    -nic none -kernel "$k" -initrd "$dir/rootfs.cpio" \
    -append "wasmbox vfs.fstab=[ \"none:/:ramfs\" \"initrd0:/:extract\" \"none:/dev:devfs\" ] -- /$m.wasm" \
    > "$log" 2>&1 || rc=$?
  tr -d '\000\r' < "$log" > "$log.txt"
  local ok=1 re
  # The guest must shut QEMU down itself: a hang (124) or a QEMU error fails the test.
  if ((rc != 0)); then echo "  qemu exit status $rc"; ok=0; fi
  for re in "$@" 'wamr: native stack [0-9]+ KiB below sp'; do
    grep -qE "$re" "$log.txt" || { echo "  missing: $re"; ok=0; }
  done
  if grep -qE 'CRIT|OPENED|NOT TRAPPED' "$log.txt"; then echo "  forbidden output found"; ok=0; fi
  if ((ok)); then
    echo "PASS $kb $m"
  else
    echo "FAIL $kb $m"
    fail=1
    sed 's/^/  | /' "$log.txt" | tail -12
  fi
}
expect build hello '^hello from wasm$' 'exited with 0$'
expect build exit3 'exited with 3$'
expect build oob 'Exception: out of bounds memory access'
expect build oob_edge 'Exception: out of bounds memory access'
expect build oob_wrap 'Exception: out of bounds memory access'
expect build recurse 'Exception: wasm operand stack overflow'
expect build grow 'grow: first grow\(1\) ok' 'grow: refused after [1-9][0-9]* more pages' 'exited with 0$'
expect build random '^random: ok$' 'exited with 0$'
expect build escape 'open /hello.wasm: No such file' 'open /: No such file' 'open /dev/null: No such file' \
  'open \.\./hello.wasm: No such file'
expect build wasi_escape 'no preopen, every path_open refused' 'exited with 0$'
expect build-tight hello 'Exception: native stack overflow'
if ((fail)); then echo "boot-tests ($2): FAILED" >&2; else echo "boot-tests ($2): all tests passed"; fi
exit "$fail"
