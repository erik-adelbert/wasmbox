#!/usr/bin/env bash
# Build the fuzz targets (M3, #182, #183) and their seed corpora.
#
#   fuzz/build.sh
#
# In the fuzzing image (fuzz/Dockerfile, pinned): WAMR at unikernel/pins.sh's commit with
# unikernel/patches/wamr-*.patch applied, the aot kernel's WAMR configuration
# (WAMR_CMAKE_FLAGS_AOT, its build type replaced: -O1 -g under the sanitizers), then the targets.
# The build stops if its WAMR defines differ from unikernel/app/wamr-sources-aot.uk's.
# The guest's parsers (unikernel/app/uk_runio.c, uk_grants.c) build unchanged, with Unikraft's
# lib/ukcpio at pins.sh's commit (unikernel/patches/unikraft-*.patch applied), over fuzz/shim.
# The seeds need this host to run the wamrc bundle: Linux arm64.
# Any $WASMBOX_WORK/fuzz/local-patches/*.patch is applied after the product's and named in
# bin/build.txt: a build with one is not the product's WAMR.
# Out: $WASMBOX_WORK/fuzz/bin/fuzz-{wasm,aot,input,input-aot,tree}, and seeds in
# $WASMBOX_WORK/fuzz/seeds/TARGET (fuzz/seeds.py: the test modules, the trap corpus's modules,
# their .aot from the CLI's own wamrc bundle, input disks and tree regions from the host's
# builders; needs unikernel/build.sh and unikernel/build-wamrc.sh first).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
# shellcheck source=../unikernel/pins.sh
source "$root/unikernel/pins.sh"
work="${WASMBOX_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/wasmbox/unikernel}"
out="$work/fuzz"
mkdir -p "$out/src" "$out/bin"

if [[ "${1:-}" != --inside ]]; then
  base="$(sed -n 's/^FROM //p' "$here/Dockerfile" | head -1)"
  [[ "$base" == *@sha256:* ]] || { echo "fuzz/Dockerfile's base is not pinned by digest" >&2; exit 1; }
  image="wasmbox-fuzz:$(git -C "$here" hash-object Dockerfile | cut -c1-12)"
  docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" "$here" >/dev/null
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -e WAMR_REPO="$WAMR_REPO" -e WAMR_COMMIT="$WAMR_COMMIT" \
    -e UK_REPO="$UK_REPO" -e UK_COMMIT="$UK_COMMIT" \
    -e WAMR_FLAGS="$WAMR_CMAKE_FLAGS_AOT" \
    -v "$root":/r:ro -v "$out":/o "$image" bash /r/fuzz/build.sh --inside
  python3 -I "$here/seeds.py" "$work"
  echo "fuzz: $out/bin/fuzz-{wasm,aot,input,input-aot,tree}; seeds in $out/seeds"
  exit 0
fi

# ---------------------------------------------------------------- inside the fuzzing image
[[ -f /.dockerenv ]] || { echo "--inside runs only in the fuzzing container" >&2; exit 1; }
fetch() { # fetch <name> <repo> <commit>: a clean checkout of exactly <commit>, patched
  local d="/o/src/$1" p
  [[ -d "$d/.git" ]] || git clone -q "$2" "$d"
  git -C "$d" cat-file -e "$3^{commit}" 2>/dev/null || git -C "$d" fetch -q origin
  git -C "$d" checkout -q --force "$3"
  git -C "$d" clean -q -fdx
  [[ "$(git -C "$d" rev-parse HEAD)" == "$3" ]] || { echo "$1: not at $3" >&2; exit 1; }
  for p in /r/unikernel/patches/"$1"-*.patch; do
    git -C "$d" apply "$p" || { echo "$p does not apply" >&2; exit 1; }
  done
}
fetch wamr "${WAMR_REPO:?}" "${WAMR_COMMIT:?}"
fetch unikraft "${UK_REPO:?}" "${UK_COMMIT:?}"
d=/o/src/wamr
# Patches kept out of the repo (experiments), after the product's.
local_patches=()
for p in /o/local-patches/*.patch; do
  [[ -f "$p" ]] || continue
  git -C "$d" apply "$p" || { echo "$p does not apply" >&2; exit 1; }
  local_patches+=("${p##*/}")
done
# The product's flags, but its build type: the sanitizers want -O1 -g (CMakeLists.txt).
flags=()
for f in ${WAMR_FLAGS:?}; do # a list of -D words (pins.sh)
  [[ "$f" == -DCMAKE_BUILD_TYPE=* ]] || flags+=("$f")
done
b=/o/build
rm -rf "$b"
cmake -S /r/fuzz -B "$b" -DCMAKE_C_COMPILER=clang-19 -DCMAKE_ASM_COMPILER=clang-19 \
  -DCMAKE_BUILD_TYPE=None -DWAMR_ROOT_DIR="$d" -DUK_ROOT_DIR=/o/src/unikraft "${flags[@]}" >/dev/null
make -s -C "$b" -j"$(nproc)" >"$b/make.log" 2>&1 ||
  { tail -n 40 "$b/make.log" >&2; exit 1; }
# The loaders must be compiled as the aot kernel's: the same defines, but the platform's.
defs() { grep -o -- '-D[A-Za-z0-9_]*\(=[^ ]*\)\?' "$@" | sed 's/^[^:]*://' | sort -u |
  grep -v -e '^-DBH_PLATFORM_' -e '^-D_GNU_SOURCE$' -e '^-DWASM_HAVE_MREMAP' || true; }
if ! diff <(defs /r/unikernel/app/wamr-sources-aot.uk) \
    <(grep '^C_DEFINES' "$b/CMakeFiles/vmlib.dir/flags.make" | defs /dev/stdin) >"$b/defs.diff"; then
  echo "the fuzz build's WAMR defines differ from unikernel/app/wamr-sources-aot.uk:" >&2
  cat "$b/defs.diff" >&2
  exit 1
fi
cp "$b"/fuzz-wasm "$b"/fuzz-aot "$b"/fuzz-input "$b"/fuzz-input-aot "$b"/fuzz-tree /o/bin/
patches=(/r/unikernel/patches/wamr-*.patch)
echo "wamr $WAMR_COMMIT, patches: ${patches[*]##*/}" >/o/bin/build.txt
patches=(/r/unikernel/patches/unikraft-*.patch)
echo "unikraft $UK_COMMIT, patches: ${patches[*]##*/}" >>/o/bin/build.txt
echo "local patches: ${local_patches[*]:-none}" >>/o/bin/build.txt
clang-19 --version | head -1 >>/o/bin/build.txt
