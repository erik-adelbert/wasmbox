# Build image for the WasmBox unikernel (unikernel/build.sh). arm64 only for now.
# Every package is pinned to an exact version; apt checks each one against Debian's signed
# index. When Debian drops a version, the build fails: bump it here and rerun the tests.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bc=1.07.1-4+b1 \
      binutils=2.44-3 \
      bison=2:3.8.2+dfsg-1+b2 \
      cmake=3.31.6-2 \
      build-essential=12.12 \
      ca-certificates=20250419+deb13u1 \
      cpio=2.15+dfsg-2 \
      flex=2.6.4-8.2+b4 \
      gcc-14=14.2.0-19 \
      git=1:2.47.3-0+deb13u1 \
      make=4.4.1-2 \
      python3=3.13.5-1 \
      qemu-system-arm=1:10.0.13+ds-0+deb13u1 \
      unzip=6.0-29+deb13u1 \
      wget=1.25.0-2 \
 && rm -rf /var/lib/apt/lists/*

# WASI SDK, for the hello and test modules.
ARG WASI_SDK=wasi-sdk-35.0-arm64-linux
ARG WASI_SDK_SHA256=9f80f1cf1a9fcbcd205a9ac1f0a73b3e979b1f21a91838969429a4fd6401c76d
RUN wget -q -O /tmp/wasi-sdk.tar.gz \
      "https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-35/${WASI_SDK}.tar.gz" \
 && echo "${WASI_SDK_SHA256}  /tmp/wasi-sdk.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/wasi-sdk.tar.gz -C /opt \
 && mv "/opt/${WASI_SDK}" /opt/wasi-sdk \
 && rm /tmp/wasi-sdk.tar.gz

ENV WASI_SDK=/opt/wasi-sdk
