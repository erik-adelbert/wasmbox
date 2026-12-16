#!/usr/bin/env bash
# M1 spike (#13), approach 1: unmodified WAMR iwasm on Unikraft's elfloader (binary compatibility),
# arm64, QEMU TCG, Cortex-A72 (the Pi 4's CPU). Throwaway research code, not the product build.
#
# Usage: design/research/m1-spike/spike.sh <empty work dir>
# Runs itself in a pinned Debian container. Network: Docker Hub (image pull, unless cached),
# deb.debian.org and github.com only.
# Exit 0 if the glibc build prints "hello from wasm" under Unikraft. Prints the musl result too.
set -euo pipefail

IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

if [[ "${1:-}" != --inside ]]; then
  work="${1:?usage: $0 <empty work dir>}"
  here="$(cd "$(dirname "$0")" && pwd)"
  mkdir -p "$work"
  exec docker run --rm -v "$(cd "$work" && pwd)":/w -v "$here":/spike:ro "$IMAGE" bash /spike/spike.sh --inside
fi

# --- pins (see README.md for where each one comes from) ---
UK_COMMIT=7351f8b563c9e6773da9fdd5bacde6ac91e32112        # unikraft RELEASE-0.21.0
ELFLOADER_COMMIT=6ecbcd08d85b4688112a3b275a9c8446cf59e25d # app-elfloader stable
LIBELF_COMMIT=c03d4ceb22a2b9e9799238f9c277a14284d313ad    # lib-libelf stable
WAMR_COMMIT=0fa421193212b3fb45c7f59ec53662cc2851fcc7      # WAMR-2.4.6
WASI_SDK=wasi-sdk-35.0-arm64-linux
WASI_SDK_SHA256=9f80f1cf1a9fcbcd205a9ac1f0a73b3e979b1f21a91838969429a4fd6401c76d
W=/w
S=/spike

log() { printf '\n=== %s\n' "$*"; }

log "toolchain"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends build-essential cmake flex bison python3 git unzip \
  wget ca-certificates bc qemu-system-arm cpio binutils file musl-tools musl-dev >/dev/null
git config --global --add safe.directory '*'
dpkg-query -W -f='${Package} ${Version}\n' gcc-14 musl-tools qemu-system-arm cmake

fetch() { # fetch <dir> <url> <commit>
  [[ -d "$W/src/$1/.git" ]] || git clone -q "$2" "$W/src/$1"
  git -C "$W/src/$1" checkout -q "$3"
  echo "$1 @ $(git -C "$W/src/$1" rev-parse HEAD)"
}

log "sources"
fetch unikraft https://github.com/unikraft/unikraft.git "$UK_COMMIT"
fetch elfloader https://github.com/unikraft/app-elfloader.git "$ELFLOADER_COMMIT"
fetch libs/libelf https://github.com/unikraft/lib-libelf.git "$LIBELF_COMMIT"
fetch wamr https://github.com/wasm-micro-runtime/wasm-micro-runtime.git "$WAMR_COMMIT"
patch="$S/unikraft-arm64-syscall-handler-include.patch"
if git -C "$W/src/unikraft" apply --reverse --check "$patch" 2>/dev/null; then
  echo "unikraft patch: already applied"
else
  git -C "$W/src/unikraft" apply "$patch" || { echo "unikraft patch does not apply" >&2; exit 1; }
fi

log "unikernel: elfloader, qemu arm64, Cortex-A72"
cd "$W/src/elfloader"
uk() { make -C "$W/src/unikraft" A="$W/src/elfloader" L="$W/src/libs/libelf" O="$W/build" "$@"; }
cat defconfigs/qemu-aarch64-9pfs "$S/a72-initrd.config" > .config
uk olddefconfig >/dev/null 2>&1
uk -j"$(nproc)" > "$W/build.log" 2>&1 || { grep -E ' error:|\*\*\*' "$W/build.log" | head -20; exit 1; }
K="$W/build/elfloader_qemu-arm64"
[[ -f "$K" && -f "$K.dbg" ]] || { echo "no kernel image in $W/build" >&2; exit 1; }
objdump -d "$K.dbg" > "$W/kernel.dis"
# ARMv8.1 LSE: CAS*, SWP*, LD<op>* and their ST<op>* aliases (op = add clr eor set smax smin umax umin)
lse=$(grep -cE '\s(cas|swp|ld(add|clr|eor|set|smax|smin|umax|umin)|st(add|clr|eor|set|smax|smin|umax|umin))[a-z]*\s' "$W/kernel.dis" || true)
echo "kernel: $(stat -c %s "$K") bytes, LSE atomics: $lse (must be 0 for the Cortex-A72)"
[[ "$lse" == 0 ]] || { echo "kernel uses LSE atomics: it won't run on the Pi 4" >&2; exit 1; }

iwasm() { # iwasm <name> <cc> <extra cflags>: static-pie, interpreter only, no threads
  local dir="$W/src/wamr/product-mini/platforms/linux/build-$1" link
  rm -rf "$dir"
  CC="$2" cmake -S "$W/src/wamr/product-mini/platforms/linux" -B "$dir" -DCMAKE_BUILD_TYPE=MinSizeRel \
    -DCMAKE_C_FLAGS="$3" -DWAMR_BUILD_INTERP=1 -DWAMR_BUILD_FAST_INTERP=1 -DWAMR_BUILD_AOT=0 \
    -DWAMR_BUILD_JIT=0 -DWAMR_BUILD_FAST_JIT=0 -DWAMR_BUILD_LIBC_WASI=1 -DWAMR_BUILD_LIBC_BUILTIN=0 \
    -DWAMR_BUILD_LIB_PTHREAD=0 -DWAMR_BUILD_THREAD_MGR=0 -DWAMR_BUILD_SHARED_MEMORY=0 \
    -DWAMR_DISABLE_HW_BOUND_CHECK=1 -DWAMR_BUILD_SIMD=0 >/dev/null  # SIMD=1 fetches simde unpinned
  cmake --build "$dir" -j"$(nproc)" -- VERBOSE=1 > "$W/iwasm-$1.log" 2>&1
  # CMake links with -pie (dynamic PIE, needs ld-linux): redo the final link as static-pie.
  link=$(grep -E ' -o iwasm(-[0-9.]+)? ' "$W/iwasm-$1.log" | tail -1) ||
    { echo "iwasm-$1: link line not found in $W/iwasm-$1.log" >&2; exit 1; }
  link=$(sed -E 's/ -pie / -static-pie /; s/ -o iwasm(-[0-9.]+)? / -static-pie -o iwasm-static /' <<<"$link")
  (cd "$dir" && eval "$link" 2>/dev/null && strip -o "$W/iwasm-$1" iwasm-static)
  file -b "$W/iwasm-$1"
}

log "iwasm (WAMR 2.4.6), glibc and musl"
iwasm glibc gcc ""
# musl-gcc: GCC's outline atomics need glibc's __getauxval; the A72 has no LSE anyway.
iwasm musl musl-gcc "-mcpu=cortex-a72 -mno-outline-atomics"

log "hello.wasm (WASI SDK 35)"
cd "$W"
if [[ ! -d "$WASI_SDK" ]]; then
  wget -q -O "$WASI_SDK.tar.gz" \
    "https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-35/$WASI_SDK.tar.gz"
  echo "$WASI_SDK_SHA256  $WASI_SDK.tar.gz" | sha256sum -c -
  tar xzf "$WASI_SDK.tar.gz"
fi
printf '#include <stdio.h>\nint main(void) { puts("hello from wasm"); return 0; }\n' > hello.c
"$WASI_SDK/bin/clang" --target=wasm32-wasip1 -O2 -o hello.wasm hello.c
"$W/iwasm-glibc" hello.wasm

log "boot under QEMU TCG, -cpu cortex-a72"
rc=1
for libc in glibc musl; do
  rm -rf "rootfs-$libc"; mkdir -p "rootfs-$libc/etc" "rootfs-$libc/tmp"
  cp "iwasm-$libc" "rootfs-$libc/iwasm"; cp hello.wasm "rootfs-$libc/"
  (cd "rootfs-$libc" && find . -mindepth 1 | sort | cpio -o -H newc --quiet) > "rootfs-$libc.cpio"
  # The first word of the command line is argv[0] and is never parsed as a parameter.
  timeout 120 qemu-system-aarch64 -machine virt -cpu cortex-a72 -m 256M -nographic -no-reboot \
    -nic none -kernel "$K" -initrd "rootfs-$libc.cpio" \
    -append 'elfloader vfs.fstab=[ "none:/:ramfs" "initrd0:/:extract" ] -- /iwasm /hello.wasm' \
    > "boot-$libc.log" 2>&1 || true
  echo "--- $libc"
  tr -d '\000\r' < "boot-$libc.log" | grep -E 'hello from wasm|Exception|CRIT: (\[|Unikraft)|ELR' || true
  if grep -q 'hello from wasm' "boot-$libc.log"; then
    echo "RESULT $libc: hello from wasm reached"
    [[ "$libc" == glibc ]] && rc=0
  else
    echo "RESULT $libc: not reached"
  fi
done
exit "$rc"
