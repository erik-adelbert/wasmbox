# Fuzzing image (M3, #182-#185): clang 19 with libFuzzer and the sanitizers (llvm-19 for
# llvm-symbolizer: stack traces with names and lines), cmake for WAMR's
# runtime, Python for the host's parsers. The same pinned base as unikernel/Dockerfile; every
# package pinned to an exact version, checked against Debian's signed index.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      age=1.2.1-1+b5 \
      ca-certificates=20250419+deb13u1 \
      clang-19=1:19.1.7-3+b1 \
      cmake=3.31.6-2 \
      git=1:2.47.3-0+deb13u1 \
      libclang-rt-19-dev=1:19.1.7-3+b1 \
      lld-19=1:19.1.7-3+b1 \
      llvm-19=1:19.1.7-3+b1 \
      make=4.4.1-2 \
      pybind11-dev=2.13.6-2 \
      python3=3.13.5-1 \
      python3-dev=3.13.5-1 \
      python3-pybind11=2.13.6-2 \
      python3-setuptools=78.1.1-0.1 \
      python3-venv=3.13.5-1 \
      wget=1.25.0-2 \
 && rm -rf /var/lib/apt/lists/*

# atheris, the fuzzer for the host's Python parsers (#184). PyPI has no arm64 wheel, so this is
# its source release, checked, built offline against this image's clang 19 (its libFuzzer),
# and Debian's pybind11 and setuptools: nothing else is downloaded.
ARG ATHERIS_VERSION=3.0.0
ARG ATHERIS_URL=https://files.pythonhosted.org/packages/f8/58/5965955898e16bee17c8379eae12194993bf641c4629016991248b862069/atheris-3.0.0.tar.gz
ARG ATHERIS_SHA256=1f0929c7bc3040f3fe4102e557718734190cf2d7718bbb8e3ce6d3eb56ef5bb3
RUN wget -q -O /tmp/atheris.tar.gz "${ATHERIS_URL}" \
 && echo "${ATHERIS_SHA256}  /tmp/atheris.tar.gz" | sha256sum -c - \
 && python3 -m venv --system-site-packages /opt/atheris \
 && CLANG_BIN=/usr/bin/clang-19 CC=clang-19 CXX=clang++-19 \
      /opt/atheris/bin/pip install --no-index --no-build-isolation --no-deps /tmp/atheris.tar.gz \
 && /opt/atheris/bin/python -c "import atheris" \
 && rm -rf /tmp/atheris.tar.gz /tmp/tmp.* /root/.cache
