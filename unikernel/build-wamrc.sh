#!/usr/bin/env bash
# Builds the product's wamrc, WAMR's AOT compiler, as a self-contained bundle (#147, ADR 0009
# decision 5): run directly on the host, in its own jail, never through a container runtime.
#
# Usage: unikernel/build-wamrc.sh   (any arm64 host with Docker; network for apt)
#
# 1. wamrc is built in a throwaway container from the base image unikernel/Dockerfile pins by
#    digest: WAMR at $WAMR_COMMIT (unikernel/pins.sh) from a clean copy of its checkout, with
#    unikernel/patches/wamr-*.patch applied, against Debian's LLVM 19 at $LLVM (below).
# 2. A runtime image: the same base, libllvm19 at $LLVM, and wamrc. Its image id (the digest of
#    its config, so of its layers) is recorded.
# 3. The bundle, extracted from that image: wamrc, every library it loads, and the image's own
#    dynamic loader, so the host's libc plays no part. It runs as
#      lib/ld-linux-aarch64.so.1 --inhibit-cache --library-path lib wamrc ...
#    (wbaot runs it so, in the jail.) SHA256SUMS lists every file; wamrc.txt the versions.
#
# Needs unikernel/build.sh to have fetched WAMR ($WASMBOX_WORK/src/wamr). Output: $WASMBOX_WORK/
# out/wamrc/, replaced as a whole.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=pins.sh
. "$here/pins.sh"
# Debian trixie's LLVM 19, the version the spike measured (#111, #121).
LLVM="1:19.1.7-3+b1"
work="${WASMBOX_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/wasmbox/unikernel}"
src="$work/src/wamr"
out="$work/out/wamrc"
stage="$work/wamrc-build"
[[ -d "$src/.git" ]] || { echo "no WAMR checkout in $src: run unikernel/build.sh first" >&2; exit 1; }
base="$(sed -n 's/^FROM //p' "$here/Dockerfile" | head -1)"
[[ "$base" == *@sha256:* ]] || { echo "unikernel/Dockerfile's base is not pinned by digest" >&2; exit 1; }

rm -rf "$stage"
mkdir -p "$stage/bundle/lib"
# 1. wamrc, as root in a throwaway container, from a copy of the checkout reset to the pin.
docker run --rm -v "$src":/wamr:ro -v "$here/patches":/p:ro -v "$stage":/o "$base" bash -c "
  set -euo pipefail
  apt-get update -qq >/dev/null
  apt-get install -y -qq --no-install-recommends llvm-19-dev=$LLVM llvm-19=$LLVM \
    libllvm19=$LLVM cmake gcc g++ make git ca-certificates zlib1g-dev libzstd-dev \
    libxml2-dev >/dev/null
  git config --global --add safe.directory '*'
  git clone -q --no-hardlinks /wamr /tmp/wamr
  git -c advice.detachedHead=false -C /tmp/wamr checkout -q --force $WAMR_COMMIT
  [[ \"\$(git -C /tmp/wamr rev-parse HEAD)\" == $WAMR_COMMIT ]]
  for p in /p/wamr-*.patch; do git -C /tmp/wamr apply \"\$p\"; done
  mkdir /tmp/b
  cd /tmp/b
  cmake /tmp/wamr/wamr-compiler -DWAMR_BUILD_WITH_CUSTOM_LLVM=1 \
    -DCMAKE_PREFIX_PATH=/usr/lib/llvm-19 -DCMAKE_BUILD_TYPE=Release > /o/cmake.log 2>&1 ||
    { tail -40 /o/cmake.log >&2; exit 1; }
  make -j\$(nproc) > /o/build.log 2>&1 || { tail -40 /o/build.log >&2; exit 1; }
  cp -L wamrc /o/wamrc
  dpkg-query -W -f='\${Package} \${Version}\n' llvm-19-dev libllvm19 cmake gcc g++ > /o/packages.txt
  chown -R $(id -u):$(id -g) /o"

# 2. The runtime image.
printf 'FROM %s\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends libllvm19=%s && rm -rf /var/lib/apt/lists/*\nCOPY wamrc /usr/local/bin/wamrc\n' \
  "$base" "$LLVM" > "$stage/Dockerfile"
img="wasmbox-wamrc:$(sha256sum "$stage/wamrc" | cut -c1-12)"
docker build -q -t "$img" -f "$stage/Dockerfile" "$stage" > /dev/null
digest="$(docker image inspect -f '{{.Id}}' "$img")"

# 3. The bundle: wamrc, the libraries ldd resolves in the image, and the image's loader.
docker run --rm --network none -u "$(id -u):$(id -g)" -v "$stage/bundle":/b "$img" bash -c '
  set -euo pipefail
  cp /usr/local/bin/wamrc /b/wamrc
  ldd /usr/local/bin/wamrc | awk "/=>/ {print \$3} /ld-linux/ {print \$1}" | sort -u |
    while read -r f; do cp -L "$f" /b/lib/; done
  dpkg-query -W -f="\${Package} \${Version}\n" libllvm19 libc6 libstdc++6 > /b/lib/.packages'
mv "$stage/bundle/lib/.packages" "$stage/runtime-packages.txt"
ld="$stage/bundle/lib/ld-linux-aarch64.so.1"
[[ -x "$ld" ]] || { echo "no ld-linux-aarch64.so.1 in the bundle" >&2; exit 1; }
version="$("$ld" --inhibit-cache --library-path "$stage/bundle/lib" "$stage/bundle/wamrc" --version)" ||
  { echo "the bundled wamrc doesn't run on this host" >&2; exit 1; }
(cd "$stage/bundle" && find . -type f ! -name SHA256SUMS | sort | xargs sha256sum) > "$stage/SHA256SUMS"
mv "$stage/SHA256SUMS" "$stage/bundle/SHA256SUMS"
{
  echo "wamrc: $version"
  echo "wamr: $WAMR_COMMIT (+ unikernel/patches/wamr-*.patch)"
  echo "image: $img $digest"
  echo "base: $base"
  echo "build packages:"
  sed 's/^/  /' "$stage/packages.txt"
  echo "runtime packages:"
  sed 's/^/  /' "$stage/runtime-packages.txt"
  echo "bundle sha256 (SHA256SUMS): $(sha256sum "$stage/bundle/SHA256SUMS" | cut -d' ' -f1)"
} > "$stage/bundle/wamrc.txt"
rm -rf "$out"
mkdir -p "$(dirname "$out")"
mv "$stage/bundle" "$out"
rm -rf "$stage"
cat "$out/wamrc.txt"
du -sh "$out" | cut -f1 | sed 's/^/size: /'
