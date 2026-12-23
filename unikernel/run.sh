#!/usr/bin/env bash
# Boots the WasmBox unikernel under QEMU and runs one WASM module. This is `make m1-run`.
#
# Usage: unikernel/run.sh [-k kernel] [-i initrd] [-a kvm|tcg] [-t seconds] [-l log] [-n] [/module.wasm]
#   -n: print the QEMU command (NUL-separated) instead of running it.
#   With no module: boots out/hello.cpio and exits 0 only if the guest prints
#   "hello from wasm" and the module exits 0 (the M1 check).
#   With a module (a path inside the initrd): prints the guest's output and exits with the
#   module's exit status; 125 if WAMR reports an exception or no result (a guest kernel crash,
#   e.g. a blocked W^X access, is named on stderr), or if the status is above 255; 124 on
#   timeout; 126 if QEMU itself fails.
# Only result lines carrying this run's tag count: a fresh random tag on the kernel command line
#   (or $WASMBOX_TAG, hex), which the module never sees, so its own output can't forge a result.
# Defaults: kernel and initrd from $WASMBOX_WORK/out (default ~/.cache/wasmbox/unikernel/out);
#   accel $WASMBOX_ACCEL or -a, else kvm if /dev/kvm is usable, else tcg; timeout 60 s (kvm)
#   or 300 s (tcg).
# Uses the host's qemu-system-aarch64 when there is one (the Pi), else the build image.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
out="${WASMBOX_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/wasmbox/unikernel}/out"
kernel="$out/product/wasmbox_qemu-arm64"
initrd=""
accel="${WASMBOX_ACCEL:-}"
limit=""
log=""
dry=0
while getopts k:i:a:t:l:n opt; do
  case "$opt" in
    k) kernel="$OPTARG" ;;
    i) initrd="$OPTARG" ;;
    a) accel="$OPTARG" ;;
    t) [[ "$OPTARG" =~ ^[0-9]+$ ]] || { echo "-t needs seconds" >&2; exit 2; }; limit="$OPTARG" ;;
    l) log="$OPTARG" ;;
    n) dry=1 ;;
    *) sed -n '3,17p' "$0" >&2; exit 2 ;;
  esac
done
shift $((OPTIND - 1))
module="${1:-}"
check_hello=0
if [[ -z "$module" ]]; then
  check_hello=1
  module=/hello.wasm
  initrd="${initrd:-$out/hello.cpio}"
fi
[[ -n "$initrd" ]] || { echo "a module needs an initrd (-i)" >&2; exit 2; }
for f in "$kernel" "$initrd"; do
  [[ -f "$f" ]] || { echo "missing $f (run unikernel/build.sh first)" >&2; exit 2; }
done
if [[ -z "$accel" ]]; then
  if [[ -r /dev/kvm && -w /dev/kvm ]]; then accel=kvm; else accel=tcg; fi
fi
case "$accel" in
  # gic-version=host follows the host's interrupt controller (GICv2 on the Pi 4).
  # highmem=off: as the product (ADR 0011).
  kvm) machine=(-machine "virt,gic-version=host,highmem=off" -accel kvm -cpu host)
       limit="${limit:-60}" ;;
  tcg) machine=(-machine "virt,highmem=off" -cpu cortex-a72); limit="${limit:-300}" ;;
  *) echo "accel must be kvm or tcg" >&2; exit 2 ;;
esac
if command -v timeout >/dev/null; then to=(timeout "$limit")
elif command -v gtimeout >/dev/null; then to=(gtimeout "$limit")
else echo "needs timeout(1) (coreutils)" >&2; exit 2; fi

tag="${WASMBOX_TAG:-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')}"
[[ "$tag" =~ ^[0-9a-f]{8,}$ ]] || { echo "WASMBOX_TAG must be 8+ hex digits" >&2; exit 2; }

kernel="$(cd "$(dirname "$kernel")" && pwd)/$(basename "$kernel")"
initrd="$(cd "$(dirname "$initrd")" && pwd)/$(basename "$initrd")"
# The first word of the command line is argv[0] and is never parsed as a parameter.
qargs=("${machine[@]}" -m 256M -nographic -no-reboot -nic none -kernel "$kernel" -initrd "$initrd"
  -append "wasmbox vfs.fstab=[ \"none:/:ramfs\" \"initrd0:/:extract\" \"none:/dev:devfs\" ] -- -t $tag $module")
if command -v qemu-system-aarch64 >/dev/null; then
  qemu=(qemu-system-aarch64)
else
  [[ "$accel" == tcg ]] || { echo "no host QEMU: KVM needs qemu-system-aarch64 on the host" >&2; exit 2; }
  image="wasmbox-unikernel:$(git -C "$here" hash-object Dockerfile | cut -c1-12)"
  docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" "$here" >/dev/null
  qemu=(docker run --rm -v "$(dirname "$kernel")":"$(dirname "$kernel")":ro
    -v "$(dirname "$initrd")":"$(dirname "$initrd")":ro "$image" qemu-system-aarch64)
fi

# -n: print the QEMU command, NUL-separated, and stop (bench/m1.py boots exactly this).
if ((dry)); then printf '%s\0' "${qemu[@]}" "${qargs[@]}"; exit 0; fi

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
rc=0
"${to[@]}" "${qemu[@]}" "${qargs[@]}" > "$tmp" 2>&1 || rc=$?
# Guest output without NULs and CRs, and without Unikraft's banner if it got that far
# (everything up to the line naming the release).
text="$(tr -d '\000\r' < "$tmp")"
if grep -q '^ *Ijiraq ' <<<"$text"; then
  text="$(printf '%s\n' "$text" | sed '1,/^ *Ijiraq /d')"
fi
[[ -z "$log" ]] || tr -d '\000\r' < "$tmp" > "$log"
[[ -z "$text" ]] || printf '%s\n' "$text"

if ((rc == 124)); then echo "run.sh: timed out after ${limit}s" >&2; exit 124; fi
if ((rc != 0)); then echo "run.sh: QEMU exited with status $rc" >&2; exit 126; fi
# Exactly one tagged result line, or none (an exception or a crash).
results="$(grep -c "^wamr\[$tag\]: .* exited with [0-9][0-9]*\$" <<<"$text" || true)"
if ((results > 1)); then echo "run.sh: $results result lines" >&2; exit 125; fi
status="$(sed -n "s/^wamr\[$tag\]: .* exited with \([0-9][0-9]*\)\$/\1/p" <<<"$text")"
if ((check_hello)); then
  if [[ "$status" == 0 ]] && grep -qx 'hello from wasm' <<<"$text"; then
    echo "run.sh: ok ($accel)"
    exit 0
  fi
  echo "run.sh: no \"hello from wasm\" with exit status 0" >&2
  exit 1
fi
if [[ -z "$status" ]]; then
  # No result: a wasm exception (WAMR printed it), or the guest kernel stopped. A blocked memory
  # access (W^X, an unmapped page) ends in a Unikraft crash dump; name it. This line is advice
  # for a human reading the output: the status is 125 either way, so forging it gains nothing.
  # An assertion failure comes first when ukvmem stops a fault (e.g. an exec from the heap): then
  # the ESR shown is the assertion's trap, not the original fault, so show the assertion too.
  if grep -q 'Unikraft Crash' <<<"$text"; then
    why="$(grep -o 'Assertion failure: .*' <<<"$text" | head -1 || true)"
    why="${why:-$(grep -o 'ESR_EL1: 0x[0-9a-f]*' <<<"$text" | head -1 || true)}"
    echo "run.sh: guest kernel crashed (${why:-no detail})" >&2
  fi
  exit 125
fi
if ((${#status} > 3 || status > 255)); then echo "run.sh: exit status $status doesn't fit" >&2; exit 125; fi
exit "$status"
