# shellcheck shell=bash disable=SC2034 # every variable is used by build.sh
# Pinned inputs of the WasmBox unikernel, sourced by build.sh. Git commits pin the sources,
# sha256 pins the downloads. Bump together with a passing tests/run-tests.sh.
UK_COMMIT=7351f8b563c9e6773da9fdd5bacde6ac91e32112   # unikraft RELEASE-0.21.0
MUSL_COMMIT=5fed64ecd7f8abb29df444c73df6d797d4efa18f # unikraft/lib-musl (stable)
WAMR_COMMIT=0fa421193212b3fb45c7f59ec53662cc2851fcc7 # WAMR-2.4.6
# lib-musl builds musl 1.2.3 from this tarball. Debian's archive holds the identical file.
MUSL_TGZ=musl-1.2.3.tar.gz
MUSL_SHA256=7d5b0b6062521e4627e099e4c9dc8248d32a30285e959b7eecaa780cf8cfd4a4
MUSL_URLS="https://www.musl-libc.org/releases/$MUSL_TGZ
https://snapshot.debian.org/archive/debian/20220501T000000Z/pool/main/m/musl/musl_1.2.3.orig.tar.gz"
UK_REPO=https://github.com/unikraft/unikraft.git
MUSL_REPO=https://github.com/unikraft/lib-musl.git
WAMR_REPO=https://github.com/wasm-micro-runtime/wasm-micro-runtime.git
