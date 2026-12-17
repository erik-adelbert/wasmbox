#!/usr/bin/env bash
# Builds the iwasm baseline (#17): WAMR's own Linux product from the unikernel's pinned WAMR
# commit, with the unikernel's configuration (unikernel/pins.sh: WAMR_CMAKE_FLAGS), so the two
# differ only in what runs under WAMR: Linux, or Unikraft under KVM.
#
# Usage: bench/build-iwasm.sh       (on the host that will run it, or one with the same libc:
#                                    CI builds on ubuntu-24.04-arm for the Pi's Ubuntu 24.04)
# Needs git, cmake, a C compiler. Output in $WASMBOX_WORK/out/bench: iwasm, iwasm.txt (versions),
# and rusage (bench/rusage.c, static), the helper bench/m1.py measures peak RSS with.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../unikernel/pins.sh
. "$here/../unikernel/pins.sh"
work="${WASMBOX_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/wasmbox/unikernel}"
src="$work/bench/wamr"
bld="$work/bench/iwasm-build"
out="$work/out/bench"

if [[ ! -d "$src/.git" ]]; then
  rm -rf "$src"
  git clone -q --filter=blob:none "$WAMR_REPO" "$src"
fi
git -C "$src" checkout -q --force "$WAMR_COMMIT"
git -C "$src" clean -q -fdx
[[ "$(git -C "$src" rev-parse HEAD)" == "$WAMR_COMMIT" ]] || { echo "WAMR is not at $WAMR_COMMIT" >&2; exit 1; }

rm -rf "$bld"
# shellcheck disable=SC2086 # word splitting of the flag list is intended
cmake -S "$src/product-mini/platforms/linux" -B "$bld" $WAMR_CMAKE_FLAGS > "$work/bench/iwasm-cmake.log" 2>&1 ||
  { echo "cmake failed, see $work/bench/iwasm-cmake.log" >&2; exit 1; }
cmake --build "$bld" -j "$(nproc)" > "$work/bench/iwasm-build.log" 2>&1 ||
  { echo "build failed, see $work/bench/iwasm-build.log" >&2; exit 1; }
mkdir -p "$out"
cp "$bld/iwasm" "$out/iwasm"
{
  echo "wamr: $WAMR_COMMIT"
  echo "cmake flags: $(tr '\n' ' ' <<<"$WAMR_CMAKE_FLAGS")"
  echo "cc: $(cc --version | head -1)"
  echo "cmake: $(cmake --version | head -1)"
  echo "libc: $(ldd --version 2>&1 | head -1)"
} > "$out/iwasm.txt"
cc -O2 -static -Wall -Wextra -Werror -o "$out/rusage" "$here/rusage.c"
echo "iwasm: $out/iwasm ($(stat -c %s "$out/iwasm") bytes), rusage: $out/rusage"

# EXPERIMENT (#40, draft PR, never merged): the nometer kernel for bench/m2_cpu.py, shipped to
# the Pi inside the bench artifact.
"$here/../unikernel/build.sh" nometer
mkdir -p "$out/nometer"
cp "$work/out/nometer/wasmbox_qemu-arm64" "$out/nometer/"
