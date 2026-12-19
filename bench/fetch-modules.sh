#!/usr/bin/env bash
# Fetches the large, real wasm modules bench/aot.py measures (#121), each pinned by URL and
# sha256: QuickJS (quickjs-ng's WASI build) and CPython for WASI (the build CPython's WASI
# maintainer publishes, interpreter plus standard library). Output in $WASMBOX_WORK/out/bench/modules.
#
# Usage: bench/fetch-modules.sh
set -euo pipefail

work="${WASMBOX_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/wasmbox/unikernel}"
out="$work/out/bench/modules"
mkdir -p "$out"
if command -v sha256sum >/dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi

# name url sha256
modules=(
  "qjs-wasi.wasm https://github.com/quickjs-ng/quickjs/releases/download/v0.18.0/qjs-wasi.wasm 2c218412cb8b17e46ee91bea7556ec38f5b9b6bd6312fddd3ceeed14aa71eaaa"
  "python-3.15.3-wasi_sdk-33.zip https://github.com/brettcannon/cpython-wasi-build/releases/download/v3.15.3/python-3.15.3-wasi_sdk-33.zip 5c16423350e8ea3fc91d197ba17a3bff79e3ff17e4378c8e47f8f69be277ae09"
)
: > "$out/modules.txt.part"
for m in "${modules[@]}"; do
  read -r name url want <<<"$m"
  if [[ ! -f "$out/$name" ]] || [[ "$("${sum[@]}" "$out/$name" | cut -d' ' -f1)" != "$want" ]]; then
    curl -sSfL --retry 3 -o "$out/$name.part" "$url"
    got="$("${sum[@]}" "$out/$name.part" | cut -d' ' -f1)"
    [[ "$got" == "$want" ]] || { echo "$name: sha256 $got, expected $want" >&2; rm -f "$out/$name.part"; exit 1; }
    mv "$out/$name.part" "$out/$name"
  fi
  echo "$name $url $want" >> "$out/modules.txt.part"
done
mv "$out/modules.txt.part" "$out/modules.txt"
cat "$out/modules.txt"
