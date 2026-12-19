#!/usr/bin/env bash
# Builds wamrc, WAMR's AOT compiler, for the host that will run it (#121): the pinned WAMR
# commit against the distribution's LLVM 19, as the product would run it on the host (ADR 0009).
#
# Usage: bench/build-wamrc.sh   (on the host that will run it, or one with the same libc and
#                                LLVM: CI builds on ubuntu-24.04-arm for the Pi's Ubuntu 24.04)
# Needs git, cmake, a C++ compiler and llvm-19-dev at $LLVM_VERSION (below). The host that runs
# wamrc needs libllvm19 at the same version. Output in $WASMBOX_WORK/out/bench/wamrc: wamrc and
# wamrc.txt (versions).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../unikernel/pins.sh
. "$here/../unikernel/pins.sh"
# Ubuntu 24.04's LLVM 19 (noble-updates). Ubuntu's LLVM is configured with LLVM_LINK_LLVM_DYLIB,
# so wamr-compiler links libLLVM.so.19.1: the host running wamrc needs the same libllvm19.
LLVM_VERSION="1:19.1.1-1ubuntu1~24.04.2"
work="${WASMBOX_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/wasmbox/unikernel}"
src="$work/bench/wamr"
bld="$work/bench/wamrc-build"
out="$work/out/bench/wamrc"

have="$(dpkg-query -W -f='${Version}' llvm-19-dev 2>/dev/null || true)"
[[ "$have" == "$LLVM_VERSION" ]] ||
  { echo "llvm-19-dev is '${have:-missing}', expected $LLVM_VERSION" >&2; exit 1; }
if [[ ! -d "$src/.git" ]]; then
  rm -rf "$src"
  git clone -q --filter=blob:none "$WAMR_REPO" "$src"
fi
git -C "$src" checkout -q --force "$WAMR_COMMIT"
git -C "$src" clean -q -fdx
[[ "$(git -C "$src" rev-parse HEAD)" == "$WAMR_COMMIT" ]] || { echo "WAMR is not at $WAMR_COMMIT" >&2; exit 1; }

rm -rf "$bld"
mkdir -p "$work/bench" "$out"
cmake -S "$src/wamr-compiler" -B "$bld" -DWAMR_BUILD_WITH_CUSTOM_LLVM=1 \
  -DCMAKE_PREFIX_PATH=/usr/lib/llvm-19 -DCMAKE_BUILD_TYPE=Release > "$work/bench/wamrc-cmake.log" 2>&1 ||
  { tail -40 "$work/bench/wamrc-cmake.log" >&2; exit 1; }
cmake --build "$bld" -j "$(nproc)" > "$work/bench/wamrc-build.log" 2>&1 ||
  { tail -40 "$work/bench/wamrc-build.log" >&2; exit 1; }
cp -L "$bld/wamrc" "$out/wamrc"
version="$("$out/wamrc" --version)" || { echo "the new wamrc doesn't run" >&2; exit 1; }
{
  echo "wamr: $WAMR_COMMIT (unpatched: the loader patch touches only the guest's runtime)"
  echo "wamrc: $version"
  echo "llvm-19-dev: $have"
  echo "links: $(ldd "$out/wamrc" | awk '/=>/ {print $1}' | tr '\n' ' ')"
  echo "c++: $(c++ --version | head -1)"
  echo "cmake: $(cmake --version | head -1)"
  echo "libc: $(ldd --version 2>&1 | head -1)"
  echo "sha256: $(sha256sum "$out/wamrc" | cut -d' ' -f1)"
} > "$out/wamrc.txt"
cat "$out/wamrc.txt"
