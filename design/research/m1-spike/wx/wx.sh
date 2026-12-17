#!/usr/bin/env bash
# M1 (#14): does the Unikraft guest enforce W^X? Boots a probe kernel per test in three configs:
#   nopaging  native/native.config as used by the spike (no LIBUKVMEM)
#   pagenowx  the same plus LIBUKVMEM and LIBPOSIX_MMAP, ENFORCE_W_XOR_X off
#   paging    the same plus LIBUKVMEM, LIBPOSIX_MMAP and ENFORCE_W_XOR_X
# then reruns the 11 WAMR boot tests (boot-tests.sh) on the paging config.
#
# Usage: design/research/m1-spike/wx/wx.sh <native.sh work dir>
#   The work dir must hold a finished native.sh run (sources, musl tarball, rootfs.cpio).
#   Results go to <work dir>/wx/. QEMU TCG: functional results only, no timings.
#   arm64 hosts only, like native.sh.
set -euo pipefail

IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

if [[ "${1:-}" != --inside ]]; then
  case "$(uname -m)" in arm64 | aarch64) ;; *) echo "arm64 hosts only" >&2; exit 1 ;; esac
  work="$(cd "${1:?usage: $0 <native.sh work dir>}" && pwd)"
  here="$(cd "$(dirname "$0")" && pwd)"
  [[ -f "$work/rootfs.cpio" && -d "$work/src/unikraft" ]] ||
    { echo "$work is not a finished native.sh work dir" >&2; exit 1; }
  exec docker run --rm -v "$work":/w -v "$here/../native":/n:ro -v "$here":/x:ro "$IMAGE" \
    bash /x/wx.sh --inside
fi

[[ -f /.dockerenv ]] || { echo "--inside runs only in the build container" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends build-essential flex bison python3 git unzip wget \
  ca-certificates bc qemu-system-arm cpio binutils >/dev/null
W=/w
R=$W/wx
rm -rf "$R" "$W"/app-wx-*
mkdir -p "$R"

PAGING='CONFIG_LIBUKVMEM=y
CONFIG_LIBPOSIX_MMAP=y
CONFIG_ENFORCE_W_XOR_X=y'
PAGENOWX='CONFIG_LIBUKVMEM=y
CONFIG_LIBPOSIX_MMAP=y
# CONFIG_ENFORCE_W_XOR_X is not set'

build() { # build <name> <main.c> <extra config> <test cflags>
  local app=$W/app-wx-$1 out=$R/$1 test_cflags=$4
  mkdir -p "$app" "$out/libmusl"
  cp /n/app/* "$app/"
  cp "$2" "$app/main.c"
  cp /n/native.config "$app/.config"
  [[ -z "$3" ]] || printf '%s\n' "$3" >> "$app/.config"
  cp "$W/musl-1.2.3.tar.gz" "$out/libmusl/"
  uk() {
    make -C "$W/src/unikraft" A="$app" L="$W/src/libs/musl" O="$out" APPWAMR_WAMR="$W/src/wamr" \
      WASMBOX_TEST_CFLAGS="$test_cflags" "$@"
  }
  uk olddefconfig > "$out.config.log" 2>&1 || { echo "olddefconfig failed: $out.config.log" >&2; exit 1; }
  uk -j"$(nproc)" > "$out.log" 2>&1 || {
    echo "build $1 failed, see $out.log" >&2
    grep -E ' error:|undefined reference' "$out.log" | head -20 || true
    exit 1
  }
  objdump -d "$out/wasmbox_qemu-arm64.dbg" > "$out.dis"
  printf '%s: %s bytes, LSE atomics %s, %s\n' "$1" "$(stat -c %s "$out/wasmbox_qemu-arm64")" \
    "$(grep -cE '\s(cas|casa|casal|casl|ldadd[a-z]*|swp[a-z]*|ldset[a-z]*|ldclr[a-z]*|ldeor[a-z]*)\s' "$out.dis" || true)" \
    "$(grep -E '^CONFIG_LIBUKVMEM=|CONFIG_ENFORCE_W_XOR_X' "$app/.config" | tr '\n' ' ')"
}

probe() { # probe <config name> <test>
  local log=$R/probe-$1-$2.log
  timeout 120 qemu-system-aarch64 -machine virt -cpu cortex-a72 -m 256M -nographic -no-reboot \
    -nic none -kernel "$R/probe-$1/wasmbox_qemu-arm64" -append "wxprobe -- $2" > "$log" 2>&1 || true
  local out
  # Each probe prints before its access, so the last wx: line shows how far it got.
  out="$(tr -d '\000\r' < "$log" |
    grep -E '^wx: .*(calling|EXECUTED|WRITTEN|returned|->|before patch|writing)|Assertion failure|Unikraft Crash|ESR_EL1' |
    sed -E 's/^\[ *[0-9.]+\] //; s/CRIT: //' | tr '\n' ' ' || true)"
  printf '%-9s %-13s %s\n' "$1" "$2" "$out"
}

build probe-nopaging /x/wxprobe.c "" ""
build probe-pagenowx /x/wxprobe.c "$PAGENOWX" ""
build probe-paging /x/wxprobe.c "$PAGING" ""
echo
for c in nopaging pagenowx paging; do
  for t in mmap-rwx mmap-rw mprotect-rx malloc text-write rodata-write; do probe "$c" "$t"; done
done

echo
echo "WAMR boot tests with paging and W^X:"
mkdir -p "$R/pg"
cp "$W/rootfs.cpio" "$R/pg/"
build pg/build /n/app/main.c "$PAGING" ""
build pg/build-tight /n/app/main.c "$PAGING" -DWASMBOX_TEST_TIGHT_STACK_BOUND
/n/boot-tests.sh "$R/pg" tcg || true
