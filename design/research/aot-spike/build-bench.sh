#!/usr/bin/env bash
# #111 spike: what bench/m2_cpu.py needs to time AOT on the Pi, built where the other kernels are
# (CI's build job, or any arm64 host with Docker): the aot kernel, wamrc from the pinned WAMR
# commit against Debian's LLVM 19 (pinned by package version, as unikernel/Dockerfile pins its
# own), and cpu_work.wasm compiled by it. Outputs go to $WASMBOX_WORK/out/bench/aot/:
#   wasmbox_qemu-arm64  the aot kernel's aottest build (unikernel/build.sh aottest, #146: the
#                       same code; the benches boot crafted marked disks only on it)
#   cpu_work.aot        cpu_work.wasm, compiled with WAMRC_FLAGS below
#   aot.txt             versions, flags and checksums
# Needs: unikernel/build.sh and unikernel/tests/run-tests.sh run first (WAMR's sources and
# cpu_work.wasm). wamrc is built from WAMR's checkout as unikernel/build.sh leaves it (its
# patches applied; they touch only the guest's AOT loader) and runs with no network, on a
# read-only copy of the module. LLVM's own dependencies float, as unikernel/Dockerfile's do.
set -euo pipefail

here="$(cd "$(dirname "$0")/../../.." && pwd)"
work="${WASMBOX_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/wasmbox/unikernel}"
[[ -f "$work/out/tests/rootfs/cpu_work.wasm" ]] ||
  { echo "no cpu_work.wasm in $work: run unikernel/build.sh, then unikernel/tests/run-tests.sh" >&2; exit 2; }
work="$(cd "$work" && pwd)"
mod="$work/out/tests/rootfs/cpu_work.wasm"
if command -v sha256sum >/dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
"$here/unikernel/build.sh" aottest
out="$work/out/bench/aot"
mkdir -p "$out"
cp "$work/out/aottest/wasmbox_qemu-arm64" "$out/"

# The base image unikernel/Dockerfile uses, and LLVM pinned by version.
base="$(sed -n 's/^FROM //p' "$here/unikernel/Dockerfile" | head -1)"
llvm="1:19.1.7-3+b1"
WAMRC_FLAGS="--target=aarch64v8 --cpu=cortex-a72 --bounds-checks=1 --stack-bounds-checks=1 --disable-simd"
mkdir -p "$out/build"
# 1. wamrc, built as root in a throwaway container from a copy of WAMR's sources (network: apt).
docker run --rm -v "$work/src/wamr":/wamr:ro -v "$out/build":/o "$base" bash -c "
  set -e
  apt-get update -qq >/dev/null
  apt-get install -y -qq --no-install-recommends llvm-19-dev=$llvm llvm-19=$llvm libllvm19=$llvm \
    cmake gcc g++ make zlib1g-dev libzstd-dev libxml2-dev >/dev/null
  cp -a /wamr /tmp/wamr
  mkdir /tmp/b
  cd /tmp/b
  cmake /tmp/wamr/wamr-compiler -DWAMR_BUILD_WITH_CUSTOM_LLVM=1 -DCMAKE_PREFIX_PATH=/usr/lib/llvm-19 \
    -DCMAKE_BUILD_TYPE=Release > /o/wamrc-cmake.log 2>&1 || { tail -40 /o/wamrc-cmake.log >&2; exit 1; }
  make -j\$(nproc) > /o/wamrc-build.log 2>&1 || { tail -40 /o/wamrc-build.log >&2; exit 1; }
  cp -L wamrc /o/wamrc
  dpkg-query -W -f='\${Package} \${Version}\n' llvm-19-dev libllvm19 cmake gcc g++ > /o/packages.txt
  chown -R $(id -u):$(id -g) /o"
# 2. A runtime image: the same base, LLVM's library at the same version, and wamrc.
printf 'FROM %s\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends libllvm19=%s && rm -rf /var/lib/apt/lists/*\nCOPY wamrc /usr/local/bin/wamrc\n' \
  "$base" "$llvm" > "$out/build/Dockerfile"
img="wasmbox-wamrc:$("${sum[@]}" "$out/build/wamrc" | cut -c1-12)"
docker build -q -t "$img" "$out/build" > /dev/null
# 3. The compile: no network, as the calling user, the module read-only.
docker run --rm --network none -u "$(id -u):$(id -g)" -w /tmp -v "$out/build":/o \
  -v "$mod":/in/cpu_work.wasm:ro "$img" bash -c "
  wamrc $WAMRC_FLAGS -o /o/cpu_work.aot /in/cpu_work.wasm > /o/wamrc-compile.log 2>&1 ||
    { tail -40 /o/wamrc-compile.log >&2; exit 1; }"
cp "$out/build/cpu_work.aot" "$out/"
{
  echo "wamr: $(git -C "$work/src/wamr" rev-parse HEAD) (+ unikernel/patches/wamr-*.patch)"
  echo "wamrc: $(docker run --rm --network none "$img" wamrc --version) (image $img)"
  echo "wamrc flags: $WAMRC_FLAGS"
  echo "base image: $base"
  sed 's/^/package: /' "$out/build/packages.txt"
  echo "cpu_work.wasm sha256: $("${sum[@]}" "$mod" | cut -d' ' -f1)"
  echo "cpu_work.aot sha256: $("${sum[@]}" "$out/cpu_work.aot" | cut -d' ' -f1)"
  echo "kernel sha256: $("${sum[@]}" "$out/wasmbox_qemu-arm64" | cut -d' ' -f1)"
} > "$out/aot.txt"
rm -rf "$out/build"
cat "$out/aot.txt"
