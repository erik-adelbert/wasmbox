# shellcheck shell=bash disable=SC2034 # every variable is used by build.sh
# Pinned inputs of the WasmBox unikernel, sourced by build.sh. Git commits pin the sources,
# sha256 pins the downloads. Bump together with a passing tests/run-tests.sh.
UK_COMMIT=7351f8b563c9e6773da9fdd5bacde6ac91e32112   # unikraft RELEASE-0.21.0
MUSL_COMMIT=5fed64ecd7f8abb29df444c73df6d797d4efa18f # unikraft/lib-musl (stable)
WAMR_COMMIT=0fa421193212b3fb45c7f59ec53662cc2851fcc7 # WAMR-2.4.6
# lib-musl builds musl 1.2.3 from this tarball, fetched from Debian's archive: the identical
# file upstream ships, and the sha256 pins it whatever the host. Not www.musl-libc.org: its
# outages and 20 s connect timeouts stalled every CI build (whose work dir starts empty).
MUSL_TGZ=musl-1.2.3.tar.gz
MUSL_SHA256=7d5b0b6062521e4627e099e4c9dc8248d32a30285e959b7eecaa780cf8cfd4a4
MUSL_URLS="https://snapshot.debian.org/archive/debian/20220501T000000Z/pool/main/m/musl/musl_1.2.3.orig.tar.gz"
UK_REPO=https://github.com/unikraft/unikraft.git
MUSL_REPO=https://github.com/unikraft/lib-musl.git
WAMR_REPO=https://github.com/wasm-micro-runtime/wasm-micro-runtime.git
# WAMR's configuration (gen-wamr-sources.sh; bench/build-iwasm.sh builds the Linux baseline with
# it): fast interpreter (ADR 0003), WASI, no threads, no SIMD, software bounds checks.
WAMR_CMAKE_FLAGS='-DCMAKE_BUILD_TYPE=MinSizeRel -DWAMR_BUILD_INTERP=1 -DWAMR_BUILD_FAST_INTERP=1
-DWAMR_BUILD_AOT=0 -DWAMR_BUILD_JIT=0 -DWAMR_BUILD_FAST_JIT=0 -DWAMR_BUILD_LIBC_WASI=1
-DWAMR_BUILD_LIBC_BUILTIN=0 -DWAMR_BUILD_LIB_PTHREAD=0 -DWAMR_BUILD_THREAD_MGR=0
-DWAMR_BUILD_SHARED_MEMORY=0 -DWAMR_DISABLE_HW_BOUND_CHECK=1 -DWAMR_BUILD_SIMD=0'
# #111 (spike): the same, plus WAMR's AOT runtime (the interpreter stays: one kernel runs both).
WAMR_CMAKE_FLAGS_AOT='-DCMAKE_BUILD_TYPE=MinSizeRel -DWAMR_BUILD_INTERP=1 -DWAMR_BUILD_FAST_INTERP=1
-DWAMR_BUILD_AOT=1 -DWAMR_BUILD_JIT=0 -DWAMR_BUILD_FAST_JIT=0 -DWAMR_BUILD_LIBC_WASI=1
-DWAMR_BUILD_LIBC_BUILTIN=0 -DWAMR_BUILD_LIB_PTHREAD=0 -DWAMR_BUILD_THREAD_MGR=0
-DWAMR_BUILD_SHARED_MEMORY=0 -DWAMR_DISABLE_HW_BOUND_CHECK=1 -DWAMR_BUILD_SIMD=0'
# The wasmtime baseline (bench/, #17): the aarch64-linux release.
WASMTIME_VERSION=v51.0.1
WASMTIME_TAR=wasmtime-v51.0.1-aarch64-linux.tar.xz
WASMTIME_SHA256=84646ecd42823fb3cbec4479d0c0c629f0e99bf441a73e3bbee0366658ca729a
WASMTIME_URL=https://github.com/bytecodealliance/wasmtime/releases/download/$WASMTIME_VERSION/$WASMTIME_TAR
# The M2 baselines (bench/m2_baselines.py, #45), fetched by the script on the Pi, outside CI.
# gVisor: the release bucket serves runsc only inside this tarball now (runsc plus the
# gvisor-bin/ sidecars it needs); the sha512 is upstream's.
GVISOR_VERSION=20261214.0
GVISOR_URL=https://storage.googleapis.com/gvisor/releases/release/$GVISOR_VERSION/aarch64/gvisor.tar.bz2
GVISOR_SHA512=0afc778f8fb97022db7de6f8cabff82c2d9e588b3630126634f2b2e0c3f3e97dc76994ee015fad0a3d611386ea445e9fdb4d84dafca63528c29abbd1fcb6f09d
FIRECRACKER_VERSION=v1.19.0
FIRECRACKER_URL=https://github.com/firecracker-microvm/firecracker/releases/download/$FIRECRACKER_VERSION/firecracker-$FIRECRACKER_VERSION-aarch64.tgz
FIRECRACKER_SHA256=73ff6d342a3a318c8c233325dbcbc422ee40713ea174d53c190bf76cd2f6d19d
# Firecracker's CI guest kernel for its v1.13 series (Linux 6.1, virtio-mmio, ext4, devtmpfs,
# GICv2 and v3 built in). No upstream checksum: this one is ours, from the first download.
FC_KERNEL_URL=https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.13/aarch64/vmlinux-6.1.141
FC_KERNEL_SHA256=69aa3308219ec1a070bc9a8e7f80c3b34056fed8ae05efb44e55f73b31adde44
