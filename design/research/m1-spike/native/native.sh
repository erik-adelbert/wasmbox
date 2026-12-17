#!/usr/bin/env bash
# M1 spike (#13), approach 2: WAMR built into a native Unikraft application over musl
# (no ELF loader, no Linux ABI), arm64, QEMU TCG, Cortex-A72 (the Pi 4's CPU).
# Throwaway research code, not the product build.
#
# Usage: design/research/m1-spike/native/native.sh <empty work dir>
# The musl source is fetched on the host (www.musl-libc.org, approved for this sandbox) and
# checked against its sha256; everything else runs in the pinned Debian image.
# Network: www.musl-libc.org, Docker Hub (image pull, unless cached), deb.debian.org, github.com.
# Exit 0 only if every test module behaves as expected (see the table at the end).
# arm64 hosts only (the WASI SDK and the QEMU invocation assume it).
set -euo pipefail

IMAGE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
MUSL_TGZ=musl-1.2.3.tar.gz
MUSL_SHA256=7d5b0b6062521e4627e099e4c9dc8248d32a30285e959b7eecaa780cf8cfd4a4

if [[ "${1:-}" != --inside ]]; then
  case "$(uname -m)" in arm64 | aarch64) ;; *) echo "arm64 hosts only" >&2; exit 1 ;; esac
  work="${1:?usage: $0 <empty work dir>}"
  here="$(cd "$(dirname "$0")" && pwd)"
  mkdir -p "$work"
  work="$(cd "$work" && pwd)"
  # A reused tree could hold edited sources or an unchecked download: start from scratch.
  for f in "$work"/* "$work"/.[!.]* "$work"/..?*; do
    [[ -e "$f" && "${f##*/}" != "$MUSL_TGZ" ]] || continue
    echo "$work must be empty (it may contain $MUSL_TGZ only)" >&2
    exit 1
  done
  rm -f "$work/$MUSL_TGZ.part"
  if [[ ! -f "$work/$MUSL_TGZ" ]]; then
    curl -fsS -o "$work/$MUSL_TGZ.part" "https://www.musl-libc.org/releases/$MUSL_TGZ"
    mv "$work/$MUSL_TGZ.part" "$work/$MUSL_TGZ"
  fi
  if command -v sha256sum >/dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
  echo "$MUSL_SHA256  $work/$MUSL_TGZ" | "${sum[@]}" -c -
  exec docker run --rm -v "$work":/w -v "$here":/n:ro -v "$here/..":/spike:ro "$IMAGE" \
    bash /n/native.sh --inside
fi

[[ -f /.dockerenv ]] || { echo "--inside runs only in the build container" >&2; exit 1; }

# --- pins (see ../README.md) ---
UK_COMMIT=7351f8b563c9e6773da9fdd5bacde6ac91e32112    # unikraft RELEASE-0.21.0
MUSL_COMMIT=5fed64ecd7f8abb29df444c73df6d797d4efa18f  # lib-musl stable
WAMR_COMMIT=0fa421193212b3fb45c7f59ec53662cc2851fcc7  # WAMR-2.4.6
WASI_SDK=wasi-sdk-35.0-arm64-linux
WASI_SDK_SHA256=9f80f1cf1a9fcbcd205a9ac1f0a73b3e979b1f21a91838969429a4fd6401c76d
W=/w

log() { printf '\n=== %s\n' "$*"; }

log "toolchain"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends build-essential flex bison python3 git unzip wget \
  ca-certificates bc qemu-system-arm cpio binutils >/dev/null
git config --global --add safe.directory '*'
# apt serves whatever trixie has today: fail if the toolchain differs from what was tested.
dpkg-query -W -f='${Package} ${Version}\n' binutils gcc-14 qemu-system-arm | sort > "$W/versions.txt"
expected='binutils 2.44-3
gcc-14 14.2.0-19
qemu-system-arm 1:10.0.13+ds-0+deb13u1'
cat "$W/versions.txt"
[[ "$(cat "$W/versions.txt")" == "$expected" ]] ||
  { printf 'toolchain differs from the tested one:\n%s\n' "$expected" >&2; exit 1; }

fetch() { # fetch <dir> <url> <commit>
  [[ -d "$W/src/$1/.git" ]] || git clone -q "$2" "$W/src/$1"
  git -C "$W/src/$1" checkout -q "$3"
  echo "$1 @ $(git -C "$W/src/$1" rev-parse HEAD)"
}

log "sources"
fetch unikraft https://github.com/unikraft/unikraft.git "$UK_COMMIT"
fetch libs/musl https://github.com/unikraft/lib-musl.git "$MUSL_COMMIT"
fetch wamr https://github.com/wasm-micro-runtime/wasm-micro-runtime.git "$WAMR_COMMIT"
patch=/spike/unikraft-arm64-syscall-handler-include.patch
if git -C "$W/src/unikraft" apply --reverse --check "$patch" 2>/dev/null; then
  echo "unikraft patch: already applied"
else
  git -C "$W/src/unikraft" apply "$patch" || { echo "unikraft patch does not apply" >&2; exit 1; }
fi

log "unikernel: WAMR + musl, qemu arm64, Cortex-A72"
build() { # build <app dir> <build dir> [WASMBOX_TEST_CFLAGS]
  local app="$W/$1" out="$W/$2" test_cflags="${3:-}" k lse
  mkdir -p "$app" "$out/libmusl"
  cp /n/app/* "$app/"
  cp /n/native.config "$app/.config"
  cp "$W/$MUSL_TGZ" "$out/libmusl/$MUSL_TGZ"   # checked on the host; lib-musl skips its download
  uk() { make -C "$W/src/unikraft" A="$app" L="$W/src/libs/musl" O="$out" APPWAMR_WAMR="$W/src/wamr" \
    WASMBOX_TEST_CFLAGS="$test_cflags" "$@"; }
  uk olddefconfig > "$out.config.log" 2>&1 || { echo "olddefconfig failed, see $out.config.log" >&2; exit 1; }
  uk -j"$(nproc)" > "$out.log" 2>&1 || {
    echo "build failed, see $out.log" >&2
    grep -E ' error:|\*\*\*|undefined reference' "$out.log" | head -20 || true
    exit 1
  }
  k="$out/wasmbox_qemu-arm64"
  [[ -f "$k" && -f "$k.dbg" ]] || { echo "no kernel image in $out" >&2; exit 1; }
  objdump -d "$k.dbg" > "$out.dis"
  lse=$(grep -cE '\s(cas|swp|ld(add|clr|eor|set|smax|smin|umax|umin)|st(add|clr|eor|set|smax|smin|umax|umin))[a-z]*\s' "$out.dis" || true)
  echo "kernel $2: $(stat -c %s "$k") bytes, LSE atomics: $lse (must be 0 for the Cortex-A72)"
  [[ "$lse" == 0 ]] || { echo "kernel uses LSE atomics: it won't run on the Pi 4" >&2; exit 1; }
}
build app build
# Mutation build: WAMR is told the stack ends 2 KiB below; its native check must fire.
build app-tight build-tight -DWASMBOX_TEST_TIGHT_STACK_BOUND

log "test modules (WASI SDK 35)"
cd "$W"
if [[ ! -d "$WASI_SDK" ]]; then
  wget -q -O "$WASI_SDK.tar.gz" \
    "https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-35/$WASI_SDK.tar.gz"
  echo "$WASI_SDK_SHA256  $WASI_SDK.tar.gz" | sha256sum -c -
  tar xzf "$WASI_SDK.tar.gz"
fi
rm -rf rootfs; mkdir -p rootfs/tmp rootfs/dev
printf '#include <stdio.h>\nint main(void) { puts("hello from wasm"); return 0; }\n' > hello.c
"$WASI_SDK/bin/clang" --target=wasm32-wasip1 -O2 -o rootfs/hello.wasm hello.c
for t in exit3 oob oob_edge oob_wrap recurse grow random escape wasi_escape; do
  "$WASI_SDK/bin/clang" --target=wasm32-wasip1 -O1 -o "rootfs/$t.wasm" "/n/tests/$t.c"
done
# In main only, the store must be "i32.store8 32" right after "local.get" (a dynamic base).
"$WASI_SDK/bin/llvm-objdump" -d rootfs/oob_wrap.wasm > oob_wrap.dis
awk '/^[0-9a-f]+ <__original_main>:/ { inmain = 1; next } /^[0-9a-f]+ </ { inmain = 0 }
  inmain && /i32\.store8[[:space:]]+32$/ && prev ~ /i32\.const[[:space:]]+1$/ && prev2 ~ /local\.get/ { found = 1 }
  inmain { prev2 = prev; prev = $0 } END { exit !found }' oob_wrap.dis ||
  { echo "oob_wrap.wasm: expected 'i32.store8 32' on a dynamic base (did clang fold it?)" >&2; exit 1; }
(cd rootfs && find . -mindepth 1 | sort | cpio -o -H newc --quiet) > rootfs.cpio

log "boot each module under QEMU TCG, -cpu cortex-a72"
fail=0
expect() { # expect <kernel build> <module> <regex that must appear>...
  local kb="$1" k="$W/$1/wasmbox_qemu-arm64" m="$2" log="$W/boot-$1-$2.log" rc=0; shift 2
  # The first word of the command line is argv[0] and is never parsed as a parameter.
  timeout 300 qemu-system-aarch64 -machine virt -cpu cortex-a72 -m 256M -nographic -no-reboot \
    -nic none -kernel "$k" -initrd "$W/rootfs.cpio" \
    -append "wasmbox vfs.fstab=[ \"none:/:ramfs\" \"initrd0:/:extract\" \"none:/dev:devfs\" ] -- /$m.wasm" \
    > "$log" 2>&1 || rc=$?
  tr -d '\000\r' < "$log" > "$log.txt"
  local ok=1 re
  # The guest must shut QEMU down itself: a hang (124) or a QEMU error fails the test.
  if ((rc != 0)); then echo "  qemu exit status $rc"; ok=0; fi
  for re in "$@" 'wamr: native stack [0-9]+ KiB below sp'; do
    grep -qE "$re" "$log.txt" || { echo "  missing: $re"; ok=0; }
  done
  if grep -qE 'CRIT|OPENED|NOT TRAPPED' "$log.txt"; then echo "  forbidden output found"; ok=0; fi
  if ((ok)); then echo "PASS $kb $m"; else echo "FAIL $kb $m"; fail=1; sed 's/^/  | /' "$log.txt" | tail -12; fi
}
expect build hello '^hello from wasm$' 'exited with 0$'
expect build exit3 'exited with 3$'
expect build oob 'Exception: out of bounds memory access'
expect build oob_edge 'Exception: out of bounds memory access'
expect build oob_wrap 'Exception: out of bounds memory access'
expect build recurse 'Exception: wasm operand stack overflow'
expect build grow 'grow: first grow\(1\) ok' 'grow: refused after [1-9][0-9]* more pages' 'exited with 0$'
expect build random '^random: ok$' 'exited with 0$'
expect build escape 'open /hello.wasm: No such file' 'open /: No such file' 'open /dev/null: No such file' \
  'open \.\./hello.wasm: No such file'
expect build wasi_escape 'no preopen, every path_open refused' 'exited with 0$'
expect build-tight hello 'Exception: native stack overflow'
if ((fail)); then echo "native.sh: FAILED" >&2; else echo "native.sh: all tests passed"; fi
exit "$fail"
