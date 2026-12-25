#!/usr/bin/env bash
# Builds the WasmBox unikernel (Unikraft + musl + WAMR fast interpreter) for QEMU arm64 virt,
# Cortex-A72, plus the hello module. This is `make m1-build`.
#
# Usage: unikernel/build.sh [product|tight|wxprobe|fuel|quiet|aot|aottest|aotdeny|sealprobe|aotsep|fc|fcfuel|fcaot|flashprobe]...
#   (default: product)
#   product  the image (ADRs 0002, 0003)
#   tight    test-only variant: WAMR's native stack bound is set 2 KiB below the caller
#   wxprobe  test-only: tests/security/wx/wxprobe.c in place of main.c, same config (W^X tests)
#   fuel     product plus WAMR's instruction metering: wasmbox run --fuel uses it (ADR 0005)
#   quiet    product, as the bench's workflow still builds it: the banner is off for all (#43)
#   aot      product plus WAMR's AOT runtime, its loader patched for W^X (ADR 0009): it runs
#            only an .aot from a marked input disk (version 3), no wasm, no fuel, no initrd
#   aottest  test-only (#146): aot, the same config, built apart: the test launcher boots
#            crafted marked disks on it, never on aot (ADR 0009 decision 4)
#   sealprobe test-only (#146): tests/security/aot/sealprobe.c in place of main.c, the aot
#            kernel's config (sealed exec tests)
#   aotsep   test-only (#146): aot, but the loader never merges .text with .data
#            (patches/wamr-test-no-merge.patch): it takes its separate-mapping path
#   aotdeny  test-only (#111): aot, but no mapping may become executable: an AOT load must fail
#   flashprobe test-only (#227): tests/security/qemu/flashprobe.c in place of main.c, same
#            config (a guest kernel that writes to the machine's flash, test_filter.py)
#   fc       product's code for Firecracker instead of QEMU (ADR 0013: the Linux boot
#            protocol, an ns16550 console, patches/fc/); out/fc/wasmbox_fc-arm64, and the
#            pinned Firecracker binary in out/firecracker/. Opt-in until its suites pass.
#   fcfuel   fuel, built for Firecracker as fc is: out/fcfuel/wasmbox_fc-arm64 (#240)
#   fcaot    aot, built for Firecracker as fc is: out/fcaot/wasmbox_fc-arm64 (#240)
# Work dir: $WASMBOX_WORK (default ~/.cache/wasmbox/unikernel, outside the repo so make check
#   doesn't lint the fetched sources): sources, builds, and out/ with
#   out/<variant>/wasmbox_qemu-arm64, out/hello.wasm and out/hello.cpio.
# Needs Docker and an arm64 host. Network: Docker Hub (base image), deb.debian.org, github.com,
#   snapshot.debian.org (the musl tarball, pins.sh).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=unikernel/pins.sh
. "$here/pins.sh"

if [[ "${1:-}" != --inside ]]; then
  case "$(uname -m)" in arm64 | aarch64) ;; *) echo "arm64 hosts only" >&2; exit 1 ;; esac
  variants="${*:-product}"
  for v in $variants; do
    case "$v" in product | tight | wxprobe | fuel | quiet | aot | aottest | aotdeny | sealprobe | aotsep | fc | fcfuel | fcaot | flashprobe) ;; *) echo "unknown variant: $v" >&2; exit 2 ;; esac
  done
  work="${WASMBOX_WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/wasmbox/unikernel}"
  mkdir -p "$work/dl"
  work="$(cd "$work" && pwd)"

  # The musl tarball is fetched here, on the host, and checked against its pin: lib-musl
  # doesn't check what it downloads, and the build container stays offline for it.
  if command -v sha256sum >/dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
  tgz="$work/dl/$MUSL_TGZ"
  if [[ ! -f "$tgz" ]]; then
    for url in $MUSL_URLS; do
      echo "fetching $url"
      if curl -fsSL --connect-timeout 20 --max-time 300 -o "$tgz.part" "$url"; then
        mv "$tgz.part" "$tgz"
        break
      fi
      rm -f "$tgz.part"
    done
    [[ -f "$tgz" ]] || { echo "could not fetch $MUSL_TGZ" >&2; exit 1; }
  fi
  # Firecracker itself, for the fc variant (ADR 0013, decision 8): the pinned release,
  # checked, its one binary put beside the kernels. The CLI runs that file and no other.
  case " $variants " in *" fc "*)
    fc_tgz="$work/dl/${FIRECRACKER_URL##*/}"
    if [[ ! -f "$fc_tgz" ]]; then
      echo "fetching $FIRECRACKER_URL"
      curl -fsSL --connect-timeout 20 --max-time 300 -o "$fc_tgz.part" "$FIRECRACKER_URL" ||
        { rm -f "$fc_tgz.part"; echo "could not fetch Firecracker" >&2; exit 1; }
      mv "$fc_tgz.part" "$fc_tgz"
    fi
    echo "$FIRECRACKER_SHA256  $fc_tgz" | "${sum[@]}" -c - >/dev/null ||
      { echo "$fc_tgz: checksum mismatch, deleted" >&2; rm -f "$fc_tgz"; exit 1; }
    fc_dir="$work/out/firecracker"
    rm -rf "$fc_dir" "$fc_dir.part"
    mkdir -p "$fc_dir.part"
    # With it, from the same archive: its seccomp filter's source and the compiler for it.
    # WasmBox's own, shorter filter is derived and compiled in the build container
    # (fc-seccomp.py; the compiler is a Linux binary), which then writes SHA256SUMS.
    fc_rel="release-$FIRECRACKER_VERSION-aarch64"
    tar -xzf "$fc_tgz" -C "$fc_dir.part" \
      "$fc_rel/firecracker-$FIRECRACKER_VERSION-aarch64" \
      "$fc_rel/seccompiler-bin-$FIRECRACKER_VERSION-aarch64" \
      "$fc_rel/seccomp-filter-$FIRECRACKER_VERSION-aarch64.json"
    mv "$fc_dir.part/$fc_rel/firecracker-$FIRECRACKER_VERSION-aarch64" "$fc_dir.part/firecracker"
    rm -rf "$work/dl/fc-seccomp"
    mv "$fc_dir.part/$fc_rel" "$work/dl/fc-seccomp"
    mv "$work/dl/fc-seccomp/seccompiler-bin-$FIRECRACKER_VERSION-aarch64" \
      "$work/dl/fc-seccomp/seccompiler-bin"
    mv "$work/dl/fc-seccomp/seccomp-filter-$FIRECRACKER_VERSION-aarch64.json" \
      "$work/dl/fc-seccomp/default.json"
    chmod 755 "$fc_dir.part/firecracker" "$work/dl/fc-seccomp/seccompiler-bin"
    echo "$FIRECRACKER_VERSION" > "$fc_dir.part/VERSION"
    mv "$fc_dir.part" "$fc_dir"
    echo "firecracker: $fc_dir/firecracker ($FIRECRACKER_VERSION)"
    ;;
  esac
  echo "$MUSL_SHA256  $tgz" | "${sum[@]}" -c - >/dev/null ||
    { echo "$tgz: checksum mismatch, deleted" >&2; rm -f "$tgz"; exit 1; }

  image="wasmbox-unikernel:$(git -C "$here" hash-object Dockerfile | cut -c1-12)"
  docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" "$here" >/dev/null
  # As the calling user: nothing root-owned is left in the work dir.
  # shellcheck disable=SC2086 # variants are single words, checked above
  exec docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e WASMBOX_KEEP_BUILD \
    -v "$here":/u:ro -v "$(cd "$here/../tests/security/wx" && pwd)":/s:ro \
    -v "$(cd "$here/../tests/security/aot" && pwd)":/sa:ro \
    -v "$(cd "$here/../tests/security/qemu" && pwd)":/sq:ro -v "$work":/w "$image" bash /u/build.sh --inside $variants
fi

# ---------------------------------------------------------------- inside the build image
[[ -f /.dockerenv ]] || { echo "--inside runs only in the build container" >&2; exit 1; }
shift
W=/w
unset MAKEFLAGS MFLAGS WASMBOX_TEST_CFLAGS   # only build() decides what reaches make

fetch() { # fetch <dir> <repo> <commit>: clean checkout of exactly <commit>
  local d="$W/src/$1"
  [[ -d "$d/.git" ]] || git clone -q "$2" "$d"
  git -C "$d" cat-file -e "$3^{commit}" 2>/dev/null || git -C "$d" fetch -q origin
  git -C "$d" checkout -q --force "$3"
  git -C "$d" clean -q -fdx
  [[ "$(git -C "$d" rev-parse HEAD)" == "$3" ]] || { echo "$1: not at $3" >&2; exit 1; }
}
fetch unikraft "$UK_REPO" "$UK_COMMIT"
fetch libs/musl "$MUSL_REPO" "$MUSL_COMMIT"
fetch wamr "$WAMR_REPO" "$WAMR_COMMIT"
for p in /u/patches/unikraft-*.patch; do   # on the clean checkout fetch just made
  git -C "$W/src/unikraft" apply "$p" || { echo "$p does not apply" >&2; exit 1; }
done
# WAMR's: the AOT loader only (W^X, checked mprotect: ADR 0003), built only into the aot kernel.
for p in /u/patches/wamr-*.patch; do
  git -C "$W/src/wamr" apply "$p" || { echo "$p does not apply" >&2; exit 1; }
done

fc_patches() { # fc_patches apply|revert: patches/fc/ on the Unikraft checkout
  local p
  for p in /u/patches/fc/unikraft-*.patch; do
    if [[ "$1" == apply ]]; then
      git -C "$W/src/unikraft" apply "$p" || { echo "$p does not apply" >&2; exit 1; }
    else
      git -C "$W/src/unikraft" apply -R "$p" || { echo "$p does not revert" >&2; exit 1; }
    fi
  done
}

build() { # build <variant>
  local v="$1" app="$W/app-$1" out="$W/build/$1" k lse base="$1" fc=0
  local -a extra=()
  # fc, fcfuel, fcaot: product, fuel and aot, built for Firecracker (ADR 0013).
  case "$v" in fc | fcfuel | fcaot) fc=1 base="${v#fc}" base="${base:-product}" ;; esac
  [[ "$v" != tight ]] || extra=(WASMBOX_TEST_CFLAGS=-DWASMBOX_TEST_TIGHT_STACK_BOUND)
  # fuel: product with WAMR's instruction metering, for --fuel (ADR 0005: it costs every run
  # about 8% on the Pi, so the product kernel goes without).
  [[ "$base" != fuel ]] ||
    extra=("WASMBOX_TEST_CFLAGS=-UWASM_ENABLE_INSTRUCTION_METERING -DWASM_ENABLE_INSTRUCTION_METERING=1")
  [[ "$base" != aot && "$v" != aottest && "$v" != sealprobe ]] || extra=(WASMBOX_AOT=1)
  [[ "$v" != aotdeny ]] || extra=(WASMBOX_AOT=1 WASMBOX_TEST_CFLAGS=-DWASMBOX_TEST_DENY_EXEC)
  [[ "$v" != aotsep ]] || extra=(WASMBOX_AOT=1 WASMBOX_TEST_CFLAGS=-DWASMBOX_TEST_NO_MERGE)
  rm -rf "$app" "$out"
  mkdir -p "$app" "$out/libmusl" "$W/out/$v"
  cp /u/app/* "$app/"
  [[ "$v" != wxprobe ]] || cp /s/wxprobe.c "$app/main.c"   # the W^X probe replaces the loader
  [[ "$v" != sealprobe ]] || cp /sa/sealprobe.c "$app/main.c" # the sealed exec probe, likewise
  [[ "$v" != flashprobe ]] || cp /sq/flashprobe.c "$app/main.c" # the flash write probe, likewise
  cp /u/defconfig "$app/.config"
  # The Pi 4 has a GICv2, which Firecracker passes on; Unikraft would pick the v3 driver alone.
  if (( fc )); then
    printf '%s\n' CONFIG_KVM_VMM_FIRECRACKER=y CONFIG_LIBUKINTCTLR_GICV2=y \
      CONFIG_LIBUKINTCTLR_GICV3=y >> "$app/.config"
    # Two changes to Unikraft for these variants alone (ADR 0013, decision 3), applied to
    # the shared checkout here and taken back after the build, so the QEMU kernels of the
    # same run are built from the checkout they were measured with:
    # - the link address: Unikraft links for a loader at 2 GiB; Firecracker v1.19 keeps the
    #   first 2 MiB of RAM and loads at 2 GiB + 2 MiB, and the image isn't position
    #   independent;
    # - a free region that starts inside a reserved one was trimmed by the reserved one's
    #   byte length, not its pages, and uk_paging_init asserts. Only Firecracker's layout
    #   (its device tree in the last 2 MiB of RAM) reaches it (first Pi run, #213).
    fc_patches apply
  fi
  cp "$W/dl/$MUSL_TGZ" "$out/libmusl/"   # checked on the host; lib-musl skips its download
  uk() {
    make -C "$W/src/unikraft" A="$app" L="$W/src/libs/musl" O="$out" APPWAMR_WAMR="$W/src/wamr" \
      "${extra[@]}" "$@"
  }
  uk olddefconfig > "$out.config.log" 2>&1 || { echo "olddefconfig failed, see $out.config.log" >&2; exit 1; }
  # No PCI bus (#43): a Kconfig `imply` brought it in once, unasked; refuse it coming back.
  if grep -q '^CONFIG_LIBUKBUS_PCI=y' "$app/.config"; then
    echo "$v: the PCI bus is enabled (see the defconfig's note, #43)" >&2
    exit 1
  fi
  if ! grep -q '^CONFIG_LIBUKBOOT_BANNER_NONE=y' "$app/.config"; then
    echo "$v: the boot banner is enabled (see the defconfig's note, #43)" >&2
    exit 1
  fi
  uk -j"$(nproc)" > "$out.log" 2>&1 || {
    echo "$v: build failed, see $out.log" >&2
    grep -E ' error:|\*\*\*|undefined reference' "$out.log" | head -20 || true
    exit 1
  }
  (( !fc )) || fc_patches revert
  if [[ "$v" == fc ]]; then
    # Firecracker's filter for WasmBox's runs (ADR 0013 decision 5): derived from the
    # release's own, compiled by the release's compiler, recorded with the binary.
    python3 /u/fc-seccomp.py "$W/dl/fc-seccomp/default.json" "$W/out/firecracker/seccomp.json"
    "$W/dl/fc-seccomp/seccompiler-bin" --target-arch aarch64 \
      --input-file "$W/out/firecracker/seccomp.json" \
      --output-file "$W/out/firecracker/seccomp.bpf" > /dev/null
    [[ -s "$W/out/firecracker/seccomp.bpf" ]] || { echo "fc: no compiled filter" >&2; exit 1; }
    # The same programs, one file a thread, as the kernel takes them: for tests to read.
    rm -rf "$W/build/fc-seccomp" && mkdir -p "$W/build/fc-seccomp"
    (cd "$W/build/fc-seccomp" && "$W/dl/fc-seccomp/seccompiler-bin" --target-arch aarch64 \
      --input-file "$W/out/firecracker/seccomp.json" --output-file x.bpf --split-output \
      > /dev/null)
    for t in api vcpu vmm; do
      mv "$W/build/fc-seccomp/$t.bpf" "$W/out/firecracker/seccomp-$t.bpf"
    done
    (cd "$W/out/firecracker" && sha256sum firecracker seccomp.bpf seccomp.json \
      seccomp-api.bpf seccomp-vcpu.bpf seccomp-vmm.bpf > SHA256SUMS)
  fi
  k="$out/wasmbox_qemu-arm64"
  (( !fc )) || k="$out/wasmbox_fc-arm64"
  [[ -f "$k" && -f "$k.dbg" ]] || { echo "$v: no kernel image in $out" >&2; exit 1; }
  if (( fc )); then
    # Loaded where it is linked? The Linux header's text_offset (8 bytes at 8) and the
    # 64-byte header come before the first segment; Firecracker loads at 2 GiB + 2 MiB.
    local first off
    first=$(readelf -lW "$k.dbg" | awk '$1 == "LOAD" { print $3; exit }')
    off=$(od -An -tu8 -j8 -N8 "$k" | tr -d ' ')
    (( first - off - 64 == 0x80200000 )) ||
      { echo "$v: linked at $first with text_offset $off: not where Firecracker loads it" >&2; exit 1; }
  fi
  # The Pi 4's Cortex-A72 is ARMv8.0: an LSE atomic would hang it silently.
  objdump -d "$k.dbg" > "$out.dis"
  lse=$(grep -cE '\s(cas|swp|ld(add|clr|eor|set|smax|smin|umax|umin)|st(add|clr|eor|set|smax|smin|umax|umin))[a-z]*\s' "$out.dis" || true)
  [[ "$lse" == 0 ]] || { echo "$v: kernel uses $lse LSE atomics, it won't run on a Cortex-A72" >&2; exit 1; }
  cp "$k" "$k.dbg" "$W/out/$v/"
  echo "$v: $W/out/$v/${k##*/} ($(stat -c %s "$k") bytes)"
  # The build tree (about 1.7 GB) is rebuilt from scratch next time: keep only out/, the log
  # and the disassembly, so CI's runner (eight variants) and small disks don't fill up.
  [[ -n "${WASMBOX_KEEP_BUILD:-}" ]] || rm -rf "$out"
}
for v in "$@"; do build "$v"; done

# The hello module, and an initrd holding only it.
# /dev is where the guest mounts devfs (WASI random_get reads /dev/urandom); /tmp is spare.
rm -rf "$W/out/hello"
mkdir -p "$W/out/hello/dev" "$W/out/hello/tmp"
"$WASI_SDK/bin/clang" --target=wasm32-wasip1 -O2 -o "$W/out/hello.wasm" /u/examples/hello.c
cp "$W/out/hello.wasm" "$W/out/hello/"
(cd "$W/out/hello" && find . -mindepth 1 | sort | cpio -o -H newc --quiet) > "$W/out/hello.cpio"
# QEMU's allowlist library (ADR 0010, #212), for the host's QEMU: it uses nothing of libc
# newer than glibc 2.34, checked here so a host older than the build image can load it.
mkdir -p "$W/out/shim"
gcc -O2 -Wall -Wextra -Werror -shared -fPIC -Wl,-z,relro,-z,now \
  -o "$W/out/shim/wbshim.so" /u/host/wbshim.c
newest="$(objdump -T "$W/out/shim/wbshim.so" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -n 1)"
[[ "$(printf '%s\n' "$newest" GLIBC_2.34 | sort -V | tail -n 1)" == GLIBC_2.34 ]] ||
  { echo "wbshim.so needs $newest" >&2; exit 1; }
(cd "$W/out/shim" && sha256sum wbshim.so > SHA256SUMS)
dpkg-query -W -f='${Package} ${Version}\n' binutils gcc-14 qemu-system-arm > "$W/out/versions.txt"
[[ ! -f "$W/out/firecracker/VERSION" ]] ||
  echo "firecracker $(cat "$W/out/firecracker/VERSION")" >> "$W/out/versions.txt"
echo "hello: $W/out/hello.wasm"
echo "shim: $W/out/shim/wbshim.so ($newest)"
