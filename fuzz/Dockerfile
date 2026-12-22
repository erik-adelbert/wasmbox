# Fuzzing image (M3, #182-#185): clang 19 with libFuzzer and the sanitizers (llvm-19 for
# llvm-symbolizer: stack traces with names and lines), cmake for WAMR's
# runtime, Python for the host's parsers. The same pinned base as unikernel/Dockerfile; every
# package pinned to an exact version, checked against Debian's signed index.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates=20250419+deb13u1 \
      clang-19=1:19.1.7-3+b1 \
      cmake=3.31.6-2 \
      git=1:2.47.3-0+deb13u1 \
      libclang-rt-19-dev=1:19.1.7-3+b1 \
      lld-19=1:19.1.7-3+b1 \
      llvm-19=1:19.1.7-3+b1 \
      make=4.4.1-2 \
      python3=3.13.5-1 \
      python3-venv=3.13.5-1 \
 && rm -rf /var/lib/apt/lists/*
