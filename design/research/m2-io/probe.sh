#!/usr/bin/env bash
# ADR 0004 probes, reproducible from the repo: serial stdin, virtio-9p, virtio-blk (and the
# virtio-blk read-only check with Unikraft's own check removed). Functional only, QEMU TCG in the
# pinned build image; no performance claims.
#
# Usage: design/research/m2-io/probe.sh [serial|9p|blk|blk-noro]...   (default: all four)
# Scratch: $PROBE_DIR (default: a new mktemp -d); each probe builds a scratch copy of unikernel/
# with a config fragment appended to defconfig (about 1.8 GB per probe build).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
P="${PROBE_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/m2io.XXXXXX")}"
img="wasmbox-unikernel:$(git -C "$repo/unikernel" hash-object Dockerfile | cut -c1-12)"
docker image inspect "$img" >/dev/null 2>&1 || docker build -q -t "$img" "$repo/unikernel" >/dev/null
echo "probe dir: $P   repo commit: $(git -C "$repo" rev-parse --short HEAD)   image: $img"
dk() { docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp "$@"; }
qemu=(timeout 280 qemu-system-aarch64 -machine virt -cpu cortex-a72 -accel tcg -m 256M
  -display none -monitor none -serial stdio -no-reboot -nic none)
fstab='vfs.fstab=[ "none:/:ramfs" "initrd0:/:extract" "none:/dev:devfs"'

# build NAME FRAGMENT [MAIN_C] [APP_PATCH] [UNIKRAFT_PATCH]: a scratch kernel in $P/NAME/work/out/product/
# APP_PATCH applies to unikernel/ (-p1); UNIKRAFT_PATCH is applied by build.sh to the Unikraft tree.
build() {
  local d="$P/$1"
  rm -rf "$d" && mkdir -p "$d/tests/security"
  cp -a "$repo/unikernel" "$d/" && cp -a "$repo/tests/security/wx" "$d/tests/security/"
  cat "$here/$2" >> "$d/unikernel/defconfig"
  [[ -z "${3:-}" ]] || cp "$here/$3" "$d/unikernel/app/main.c"
  [[ -z "${4:-}" ]] || (cd "$d/unikernel" && git apply -p1 "$here/$4")
  if [[ -n "${5:-}" ]]; then
    cp "$here/$5" "$d/unikernel/patches/"
    python3 - "$d/unikernel/build.sh" "$5" <<'PY'
import sys
p, patch = sys.argv[1], sys.argv[2]; s = open(p).read()
a = 'git -C "$W/src/unikraft" apply /u/patches/unikraft-arm64'
assert s.count(a) == 1
s = s.replace(a, 'git -C "$W/src/unikraft" apply /u/patches/' + patch + ' &&\n  ' + a)
open(p, 'w').write(s)
PY
  fi
  (cd "$d" && WASMBOX_WORK="$d/work" bash unikernel/build.sh product) > "$d/build.log" 2>&1 ||
    { tail -5 "$d/build.log"; exit 1; }
  printf '%s kernel: %s bytes\n' "$1" "$(stat -c %s "$d/work/out/product/wasmbox_qemu-arm64")"
}

# echo.wasm (wasi-sdk from the image, -O2) in an initrd with /dev, /tmp and /io.
modules() {
  [[ -f "$P/echo.cpio" ]] && return
  mkdir -p "$P/root"
  # shellcheck disable=SC2016  # expanded inside the container
  dk -v "$here":/r:ro -v "$P":/t "$img" bash -c 'set -e; cd /t/root; mkdir -p dev tmp io
    "$WASI_SDK/bin/clang" --target=wasm32-wasip1 -O2 -o echo.wasm /r/echo.c
    find . -mindepth 1 | sort | cpio -o -H newc --quiet > /t/echo.cpio'
}

fnv() { python3 -c 'import sys
h=1469598103934665603
for b in open(sys.argv[1],"rb").read(): h=((h^b)*1099511628211)&0xffffffffffffffff
print("host  fnv1a %016x" % h)' "$1"; }

probe_serial() {
  modules
  local k="${WASMBOX_WORK:-$HOME/.cache/wasmbox/unikernel}/out/product"
  [[ -f "$k/wasmbox_qemu-arm64" ]] || (cd "$repo" && make --no-print-directory m1-build >/dev/null)
  printf 'hello stdin\n' | docker run --rm -i -v "$k":/k:ro -v "$P":/t:ro "$img" "${qemu[@]}" \
    -kernel /k/wasmbox_qemu-arm64 -initrd /t/echo.cpio \
    -append "wasmbox $fstab ] -- -t 0123456789abcdef /echo.wasm" | tr -d '\r' | grep -aE '^echo:|exited'
}

probe_9p() {
  modules; build 9p 9p.config "" 9p-main.patch
  local io="$P/share"; rm -rf "$io"; mkdir -p "$io"
  python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(256))*4096 + b"tail\r\n\x04end")' > "$io/stdin"
  dk -v "$P/9p/work/out":/k:ro -v "$P":/t:ro -v "$io":/io "$img" "${qemu[@]}" \
    -kernel /k/product/wasmbox_qemu-arm64 -initrd /t/echo.cpio \
    -fsdev local,id=io,path=/io,security_model=none -device virtio-9p-device,fsdev=io,mount_tag=io \
    -append "wasmbox $fstab \"io:/io:9pfs\" ] -- -t 0123456789abcdef /echo.wasm" 2>&1 |
    tr -d '\r' | grep -aE 'probe fds|exited|CRIT: \[|ERR' | head -4 || true
  cmp "$io/stdin" "$io/stdout" && echo "host  stdout BYTE-IDENTICAL to stdin ($(stat -c %s "$io/stdin") bytes)"
  echo "host  stderr: $(cat "$io/stderr")"
}

# blk NAME [UNIKRAFT_PATCH]
probe_blk() {
  build "$1" blk.config blkprobe.c "" "${2:-}"
  local d="$P/disks-$1"; rm -rf "$d"; mkdir -p "$d"
  head -c 1048576 /dev/urandom > "$d/in.img"; truncate -s 1M "$d/out.img"
  (cd "$d" && sha256sum in.img > in.sha); fnv "$d/in.img"
  dk -v "$P/$1/work/out":/k:ro -v "$d":/d "$img" "${qemu[@]}" -kernel /k/product/wasmbox_qemu-arm64 \
    -drive file=/d/in.img,if=none,id=in,format=raw,readonly=on -device virtio-blk-device,drive=in \
    -drive file=/d/out.img,if=none,id=out,format=raw -device virtio-blk-device,drive=out \
    -append wasmbox 2>&1 | tr -d '\r' | grep -aE 'blkprobe|CRIT|ERR'
  echo "host  qemu exit ${PIPESTATUS[0]}"
  (cd "$d" && sha256sum -c in.sha | sed 's/^/host  /')
  python3 -c 'import sys
d=open(sys.argv[1],"rb").read()
print("host  out.img pattern", "OK" if all(d[i]==(i&0xff) for i in range(len(d))) else "MISMATCH", len(d))' "$d/out.img"
}

for p in "${@:-serial 9p blk blk-noro}"; do
  for q in $p; do
    echo "== $q"
    case "$q" in
      serial) probe_serial ;;
      9p) probe_9p ;;
      blk) probe_blk blk ;;
      blk-noro) probe_blk blk-noro blk-no-ro-check.patch ;;
      *) echo "unknown probe: $q" >&2; exit 2 ;;
    esac
  done
done
