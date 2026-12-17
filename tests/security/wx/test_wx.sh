#!/usr/bin/env bash
# W^X in the guest (#24, ADR 0003): code written to the heap or to mmap memory never runs, our
# own .text and .rodata can't be written, and every such attempt stops the guest with a crash
# run.sh names. WAMR's mapping layer (uk_memmap.c) refuses executable memory. The control
# probe (RW, then mprotect to RX) must still run, which shows the probe kernel can execute
# what it writes.
#
# Needs the wxprobe kernel and hello.cpio (any initrd will do) from unikernel/build.sh:
#   $WASMBOX_WORK/out/wxprobe/wasmbox_qemu-arm64   (make m1-test builds it)
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
run="$here/../../../unikernel/run.sh"
work="${WASMBOX_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/wasmbox/unikernel}"
kernel="$work/out/wxprobe/wasmbox_qemu-arm64"
initrd="$work/out/hello.cpio"
for f in "$kernel" "$initrd"; do
  [[ -f "$f" ]] || { echo "missing $f (unikernel/build.sh wxprobe)" >&2; exit 2; }
done

fail=0
probe() { # probe <name> <expected run.sh status> <regex that must appear>...
  local p="$1" want="$2" rc=0 got re ok=1
  shift 2
  got="$("$run" -k "$kernel" -i "$initrd" -t 60 "/$p" 2>&1)" || rc=$?
  if [[ "$rc" != "$want" ]]; then echo "  exit status $rc, expected $want"; ok=0; fi
  for re in "$@"; do
    grep -qE "$re" <<<"$got" || { echo "  missing: $re"; ok=0; }
  done
  if grep -qE 'NOT BLOCKED' <<<"$got"; then echo "  the access went through"; ok=0; fi
  if ((ok)); then
    echo "PASS wx $p"
  else
    echo "FAIL wx $p"
    tail -8 <<<"$got" | sed 's/^/  | /'
    fail=1
  fi
}

# An exec from heap or mmap memory: the jump happened, and ukvmem stopped the fault (it reads an
# exec fault on a present page as a read; only this assertion stops it, ADR 0003 N10).
no_exec() {
  probe "$1" 125 "^wx: $1: jump\$" 'Assertion failure: fault->type & 0x04' '^run\.sh: guest kernel crashed'
}
# A write to .text or .rodata: a data abort on a write, as a permission fault (ESR 0x9600004c-f).
no_write() {
  probe "$1" 125 "^wx: $1: attempt\$" 'ESR_EL1: 0x0*9600004[c-f]' '^run\.sh: guest kernel crashed'
}

no_exec malloc
no_exec mmap-rw
no_exec mmap-rwx
no_write text-write
no_write rodata-write
probe mprotect-rx 0 '^wx: mprotect-rx: jump$' '^wx: mprotect-rx: RX page returned 42$'
probe os-mmap-exec 0 '^wx: os-mmap-exec: refused$'
probe os-mprotect-exec 0 '^wx: os-mprotect-exec: refused$'

((fail == 0)) || { echo "test_wx: FAILED"; exit 1; }
echo "test_wx: all passed"
