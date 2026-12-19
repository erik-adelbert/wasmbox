#!/usr/bin/env bash
# Builds the iwasm baseline (#17): WAMR's own Linux product from the unikernel's pinned WAMR
# commit, with the unikernel's configuration (unikernel/pins.sh: WAMR_CMAKE_FLAGS), so the two
# differ only in what runs under WAMR: Linux, or Unikraft under KVM.
#
# Usage: bench/build-iwasm.sh       (on the host that will run it, or one with the same libc:
#                                    CI builds on ubuntu-24.04-arm for the Pi's Ubuntu 24.04)
# Needs git, cmake, a C compiler. Output in $WASMBOX_WORK/out/bench: iwasm, iwasm.txt (versions),
# rusage (bench/rusage.c, static), the helper bench/m1.py measures peak RSS with, and fc-init
# (bench/fc-init.c, static), the Firecracker baseline guest's /init (#45).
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
# At -O2, as the unikernel compiles WAMR (Unikraft's CONFIG_OPTIMIZE_PERF), not MinSizeRel's -Os:
# that alone made iwasm 35% slower on cpu_work (#94).
iwasm_cflags="-O2 -DNDEBUG"
# shellcheck disable=SC2086 # word splitting of the flag list is intended
cmake -S "$src/product-mini/platforms/linux" -B "$bld" $WAMR_CMAKE_FLAGS \
  "-DCMAKE_C_FLAGS_MINSIZEREL=$iwasm_cflags" > "$work/bench/iwasm-cmake.log" 2>&1 ||
  { echo "cmake failed, see $work/bench/iwasm-cmake.log" >&2; exit 1; }
cmake --build "$bld" -j "$(nproc)" > "$work/bench/iwasm-build.log" 2>&1 ||
  { echo "build failed, see $work/bench/iwasm-build.log" >&2; exit 1; }
mkdir -p "$out"
cp "$bld/iwasm" "$out/iwasm"
# #94's variants, which bench/m2_cpu.py times: iwasm as built before #94 (MinSizeRel's -Os), then
# also tuned for the Pi's core as the unikernel is (CONFIG_MCPU_ARM64_CORTEX_A72), then also
# without what Ubuntu's gcc adds by default and the unikernel lacks (FORTIFY, stack protector,
# stack-clash protection) and with -fPIC's semantic interposition off (CMake's trailing -fPIC
# itself stays).
variants=("Os:-Os -DNDEBUG" "O2-a72:-O2 -mcpu=cortex-a72 -DNDEBUG"
  "O2-a72-bare:-O2 -mcpu=cortex-a72 -DNDEBUG -fno-semantic-interposition -fno-stack-protector -fno-stack-clash-protection -U_FORTIFY_SOURCE")
for v in "${variants[@]}"; do
  name="${v%%:*}"
  rm -rf "$bld-$name"
  # shellcheck disable=SC2086 # word splitting of the flag list is intended
  cmake -S "$src/product-mini/platforms/linux" -B "$bld-$name" $WAMR_CMAKE_FLAGS \
    "-DCMAKE_C_FLAGS_MINSIZEREL=${v#*:}" >> "$work/bench/iwasm-cmake.log" 2>&1 ||
    { echo "cmake ($name) failed, see $work/bench/iwasm-cmake.log" >&2; exit 1; }
  cmake --build "$bld-$name" -j "$(nproc)" >> "$work/bench/iwasm-build.log" 2>&1 ||
    { echo "build ($name) failed, see $work/bench/iwasm-build.log" >&2; exit 1; }
  cp "$bld-$name/iwasm" "$out/iwasm-$name"
done
{
  echo "wamr: $WAMR_COMMIT"
  echo "cmake flags: $(tr '\n' ' ' <<<"$WAMR_CMAKE_FLAGS") C flags $iwasm_cflags"
  for v in "${variants[@]}"; do echo "iwasm-${v%%:*}: the same, C flags ${v#*:}"; done
  # What the compiler adds by default, then each build's real C flags (its interpreter's).
  echo "cc defaults: $(cc -Q --help=common 2>/dev/null | grep -E 'fstack-protector|fstack-clash|fsemantic-interposition|fPIC|fPIE' | tr -s ' \t' ' ' | tr '\n' ';')"
  echo "cc FORTIFY at -O2: $(echo | cc -O2 -dM -E - | grep -o '_FORTIFY_SOURCE [0-9]*' || echo none)"
  echo "iwasm vmlib: $(grep -h '^C_FLAGS' "$bld/CMakeFiles/vmlib.dir/flags.make" | tr -s ' ')"
  for v in "${variants[@]}"; do
    echo "iwasm-${v%%:*} vmlib: $(grep -h '^C_FLAGS' "$bld-${v%%:*}/CMakeFiles/vmlib.dir/flags.make" | tr -s ' ')"
  done
  echo "cc: $(cc --version | head -1)"
  echo "cmake: $(cmake --version | head -1)"
  echo "libc: $(ldd --version 2>&1 | head -1)"
} > "$out/iwasm.txt"
cc -O2 -static -Wall -Wextra -Werror -o "$out/rusage" "$here/rusage.c"
cc -O2 -static -Wall -Wextra -Werror -o "$out/fc-init" "$here/fc-init.c"
echo "iwasm: $out/iwasm ($(stat -c %s "$out/iwasm") bytes), rusage: $out/rusage, fc-init: $out/fc-init"
