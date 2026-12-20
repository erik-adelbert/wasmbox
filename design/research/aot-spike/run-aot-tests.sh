#!/usr/bin/env bash
# #111 spike: M1's behaviour tests, AOT-compiled by wamrc, on the aot kernel (unikernel/build.sh
# aot), under QEMU (TCG here; KVM where /dev/kvm is usable). Function only: no timing.
#
# Usage: design/research/aot-spike/run-aot-tests.sh WAMRC_IMAGE
#   WAMRC_IMAGE: a Docker image with wamrc on its PATH (design/research/aot-spike/README.md)
# Needs: unikernel/build.sh aot, then unikernel/tests/run-tests.sh (it builds the test modules).
# shellcheck disable=SC2317 # the spike's script, unreachable below the historical exit
set -euo pipefail

# Historical (#111): since #146 the aot kernel takes no initrd (it runs only an .aot from a marked
# input disk), so every boot below would be refused. Kept as the spike's record; AOT behaviour
# under the product's rules is tests/security/aot/ (#146, #152).
echo "run-aot-tests.sh: historical; the aot kernel has no initrd path since #146 (tests/security/aot/)" >&2
exit 2

here="$(cd "$(dirname "$0")/../../.." && pwd)"
img="${1:?usage: $0 WAMRC_IMAGE}"
work="${WASMBOX_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/wasmbox/unikernel}"
mods="$work/out/tests/rootfs"
kernel="$work/out/aot/wasmbox_qemu-arm64"
[[ -f "$kernel" ]] || { echo "no $kernel: run unikernel/build.sh aot" >&2; exit 2; }
[[ -d "$mods" ]] || { echo "no $mods: run unikernel/tests/run-tests.sh" >&2; exit 2; }
t="$(mktemp -d "${TMPDIR:-/tmp}/aot-spike.XXXXXX")"
mkdir -p "$t/root/dev" "$t/root/tmp" "$t/logs"

# The flags the product would use: software bounds checks (the kernel has no hardware bound
# check: WAMR_DISABLE_HW_BOUND_CHECK), native stack checks, no SIMD (the kernel has none).
WAMRC_FLAGS="--target=aarch64v8 --cpu=cortex-a72 --bounds-checks=1 --stack-bounds-checks=1 --disable-simd"
docker run --rm --network none -u "$(id -u):$(id -g)" -w /tmp -e WAMRC_FLAGS="$WAMRC_FLAGS" \
  -v "$mods":/mods:ro -v "$t/root":/o -v "$t/logs":/l "$img" bash -c '
  for f in /mods/*.wasm; do
    n=$(basename "$f" .wasm)
    # shellcheck disable=SC2086
    wamrc $WAMRC_FLAGS -o "/o/$n.aot" "$f" > "/l/$n.log" 2>&1 || echo "wamrc failed: $n"
  done'
uk="wasmbox-unikernel:$(git -C "$here/unikernel" hash-object Dockerfile | cut -c1-12)"
docker run --rm --network none -u "$(id -u):$(id -g)" -v "$t":/a "$uk" \
  bash -c 'cd /a/root && find . -mindepth 1 | sort | cpio -o -H newc --quiet > /a/aot.cpio'

fail=0 limit=()
expect() { # expect <module> <exit status> <regex>...: as unikernel/tests/run-tests.sh
  local m="$1" want="$2" rc=0 got re ok=1 tag pfx
  shift 2
  tag="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
  pfx='wamr\['"$tag"'\]'
  got="$(WASMBOX_TAG="$tag" "$here/unikernel/run.sh" ${limit[@]+"${limit[@]}"} -k "$kernel" \
    -i "$t/aot.cpio" -l "$t/logs/run-$m.log" "/$m.aot" 2>&1)" || rc=$?
  limit=()
  [[ "$rc" == "$want" ]] || { echo "  exit status $rc, expected $want"; ok=0; }
  for re in "$@"; do
    re="${re//@/$pfx}"
    grep -qE "$re" <<<"$got" || { echo "  missing: $re"; ok=0; }
  done
  if grep -qE 'CRIT|OPENED|PREOPEN|NOT TRAPPED|FAILED' <<<"$got"; then echo "  forbidden output"; ok=0; fi
  if ((ok)); then echo "PASS $m"; else echo "FAIL $m"; fail=1; tail -8 <<<"$got" | sed 's/^/  | /'; fi
}
expect hello 0 '^hello from wasm$' '^@: /hello.aot exited with 0$'
expect mem_touch 0 '^mem_touch: 16 MiB touched, checksum 522240$' '^@: /mem_touch.aot exited with 0$'
expect exit3 3 '^@: /exit3.aot exited with 3$'
expect exit256 125 '^@: /exit256.aot exited with 256$'
expect nonl 3 '^@: /nonl.aot exited with 3$'
expect forge 125 '^@: Exception: unreachable$'
expect oob 125 '^@: Exception: out of bounds memory access$'
expect oob_edge 125 '^@: Exception: out of bounds memory access$'
expect oob_wrap 125 '^@: Exception: out of bounds memory access$'
# AOT code has no operand stack: deep recursion must hit the native stack check instead.
expect recurse 125 '^@: Exception: (wasm operand|native) stack overflow$'
expect grow 0 'grow: first grow\(1\) ok' 'grow: refused after [1-9][0-9]* more pages' '^@: /grow.aot exited with 0$'
expect heapoom 0 '^heapoom: fd_write small: errno 0$' '^heapoom: fd_write big: errno [1-9]' \
  '^heapoom: sock_recv big: errno 48$' '^heapoom: survived$' '^@: /heapoom.aot exited with 0$'
expect random 0 '^random: ok$'
expect escape 0 'open /hello.wasm: No such file' 'open /: No such file' 'open /dev/null: No such file'
expect wasi_escape 0 'no preopen, every path_open refused'
expect cpu_work 0 'checksum'
limit=(-t 20)
expect loop 124 '^loop: start$'
echo "logs: $t/logs"
exit "$fail"
