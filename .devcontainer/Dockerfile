# WasmBox dev & CI toolchain. Every external artifact is pinned by version AND sha256.
# Bump procedure: edit the ARGs below, update both checksums, open a `harness` PR.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256_ARM64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
ARG GITLEAKS_SHA256_AMD64=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG HADOLINT_VERSION=2.16.1
ARG HADOLINT_SHA256_ARM64=1456de767eff1cdd566a4a2f73d600f98d9f7af7e010212de98b40a02e02802e
ARG HADOLINT_SHA256_AMD64=a61d39d96e6567f80066a978f37374116392ebae7024f1e09130eb1c96402244
ARG ACTIONLINT_VERSION=1.7.12
ARG ACTIONLINT_SHA256_ARM64=325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6
ARG ACTIONLINT_SHA256_AMD64=8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8
ARG TFLINT_VERSION=0.66.0
ARG TFLINT_SHA256_ARM64=1105a0a5ddee7cdac7957a3475571a946b839192ea1bc0c722c6c4686001067e
ARG TFLINT_SHA256_AMD64=22be11cadc25cd02401e94c0ccc91aa63467debb8485c2a755d98f4c0a9d1e2e
ARG TERRAFORM_VERSION=1.17.3
ARG TERRAFORM_SHA256_ARM64=f776c79bfd8ab9c2ddef36a2a2c27b8b44f9cd0ab56f7e6ce1e39e5884a985db
ARG TERRAFORM_SHA256_AMD64=c020da3e2b9e6ab1484119034bfe4233aa2b1669fc10e2455edded020ccd0510

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl git jq make unzip xz-utils openssh-client \
      shellcheck yamllint python3 \
      clang clang-format clang-tidy cppcheck \
 && rm -rf /var/lib/apt/lists/*

# The temp dir is created and removed in this single layer.
# hadolint ignore=DL3003
RUN set -eu; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      arm64) gl=arm64; hl=arm64;  al=arm64; tl=arm64; tf=arm64; \
             s_gl=$GITLEAKS_SHA256_ARM64; s_hl=$HADOLINT_SHA256_ARM64; s_al=$ACTIONLINT_SHA256_ARM64; s_tl=$TFLINT_SHA256_ARM64; s_tf=$TERRAFORM_SHA256_ARM64 ;; \
      amd64) gl=x64;   hl=x86_64; al=amd64; tl=amd64; tf=amd64; \
             s_gl=$GITLEAKS_SHA256_AMD64; s_hl=$HADOLINT_SHA256_AMD64; s_al=$ACTIONLINT_SHA256_AMD64; s_tl=$TFLINT_SHA256_AMD64; s_tf=$TERRAFORM_SHA256_AMD64 ;; \
      *) echo "unsupported arch $arch" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; cd "$tmp"; \
    fetch() { curl -fsSL -o "$1" "$2"; echo "$3  $1" | sha256sum -c -; }; \
    fetch gitleaks.tgz   "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gl}.tar.gz" "$s_gl"; \
    tar -xzf gitleaks.tgz gitleaks && install -m0755 gitleaks /usr/local/bin/; \
    fetch hadolint       "https://github.com/hadolint/hadolint/releases/download/v${HADOLINT_VERSION}/hadolint-linux-${hl}" "$s_hl"; \
    install -m0755 hadolint /usr/local/bin/; \
    fetch actionlint.tgz "https://github.com/rhysd/actionlint/releases/download/v${ACTIONLINT_VERSION}/actionlint_${ACTIONLINT_VERSION}_linux_${al}.tar.gz" "$s_al"; \
    tar -xzf actionlint.tgz actionlint && install -m0755 actionlint /usr/local/bin/; \
    fetch tflint.zip     "https://github.com/terraform-linters/tflint/releases/download/v${TFLINT_VERSION}/tflint_linux_${tl}.zip" "$s_tl"; \
    unzip -q tflint.zip && install -m0755 tflint /usr/local/bin/; \
    fetch terraform.zip  "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_${tf}.zip" "$s_tf"; \
    unzip -q -o terraform.zip terraform && install -m0755 terraform /usr/local/bin/; \
    cd /; rm -rf "$tmp"

# Marker so `make check` knows it is already inside the toolchain.
ENV WASMBOX_DEVCONTAINER=1
# The workspace is bind-mounted with a foreign owner.
RUN git config --system --add safe.directory '*'
WORKDIR /workspace
