# WasmBox: single entry point for humans, the agent, git hooks and CI.
#
#   make check   full gate (the definition of "done"), runs inside the devcontainer image
#   make hooks   install git hooks (once per clone)
#   make lock    regenerate harness.lock after an approved protected-file change
#   make m1-build / m1-run / m1-test   the unikernel (unikernel/README.md), on an arm64 host
#
# Outside the devcontainer, the check targets re-execute themselves inside the pinned image,
# so the sandbox, the Mac (colima) and CI all run the exact same tools. The m1 targets run on
# the host: they use Docker themselves, and m1-run uses the host's QEMU and KVM when present.

SHELL := bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := check

IMAGE_TAG := $(shell git hash-object .devcontainer/Dockerfile | cut -c1-12)
IMAGE     ?= wasmbox-dev:$(IMAGE_TAG)
# Commits to lint: everything not yet on origin/main (or all of HEAD on a fresh clone).
BASE      ?= $(shell git rev-parse -q --verify origin/main 2>/dev/null || true)
RANGE     := $(if $(BASE),$(BASE)..HEAD,HEAD)

INNER_TARGETS := check check-prepush lint lint-shell lint-yaml lint-actions lint-docker lint-tf lint-c \
                 secrets secrets-staged lock-verify commits test

.PHONY: $(INNER_TARGETS) hooks lock image shell help m1-build m1-run m1-test

ifeq ($(WASMBOX_DEVCONTAINER),)
# ---- host side: delegate to the container ---------------------------------------------
$(INNER_TARGETS): image
	@docker run --rm -v "$(CURDIR)":/workspace -w /workspace \
	  -e HOME=/tmp -e BASE="$(BASE)" \
	  $(IMAGE) make --no-print-directory $@

image:
	@docker image inspect $(IMAGE) >/dev/null 2>&1 || \
	  docker build -q -t $(IMAGE) .devcontainer >/dev/null

shell: image
	@docker run --rm -it -v "$(CURDIR)":/workspace -w /workspace $(IMAGE) bash
else
# ---- inside the devcontainer ---------------------------------------------------------
SH_FILES := $(shell git ls-files -co --exclude-standard '*.sh' '.githooks/*')
C_FILES  := $(shell git ls-files -co --exclude-standard '*.c' '*.h')

check: lint secrets lock-verify commits test
	@echo "== make check: OK"

# The pre-push hook: everything in `check`, but a stale harness.lock only warns. Only Erika
# may update the lock, so without this the agent could never push a protected-path change
# for him to sign (issue #2). The merge stays blocked: CI runs the full `check`, and `gate`
# requires his signed head commit. tests/harness/test_prepush.sh keeps the two lists in sync.
check-prepush: lint secrets commits test
	@harness/lock.sh verify || \
	  echo "== WARNING: harness.lock is stale. Push allowed; CI 'check' and 'gate' block the merge until Erika's signed commit updates it." >&2
	@echo "== make check-prepush: OK"

lint: lint-shell lint-yaml lint-actions lint-docker lint-tf lint-c

lint-shell:
	@echo "== shellcheck"; shellcheck -x $(SH_FILES)

lint-yaml:
	@echo "== yamllint"; yamllint -s .

lint-actions:
	@echo "== actionlint"; actionlint

lint-docker:
	@echo "== hadolint"; hadolint .devcontainer/Dockerfile unikernel/Dockerfile

lint-tf:
	@echo "== terraform fmt + tflint"
	@terraform fmt -check -recursive infra
	@tflint --chdir=infra/github --config="$(CURDIR)/.tflint.hcl"

lint-c:
	@echo "== clang-format"
	@$(if $(C_FILES),clang-format --dry-run --Werror $(C_FILES),true)

secrets:
	@echo "== gitleaks (history + working tree)"
	@gitleaks git --redact --no-banner -l warn .
	@gitleaks dir --redact --no-banner -l warn .

secrets-staged:
	@gitleaks git --staged --redact --no-banner -v .

lock-verify:
	@harness/lock.sh verify

commits:
	@echo "== commitlint $(RANGE)"
	@if git rev-parse -q --verify HEAD >/dev/null; then \
	  harness/commitlint.sh --range "$(RANGE)"; else echo "(no commits yet)"; fi

test:
	@echo "== harness self-tests"
	@for t in tests/harness/test_*.sh; do bash "$$t"; done
	@echo "== run I/O format unit tests"
	@PYTHONDONTWRITEBYTECODE=1 python3 unikernel/host/test_wbio.py
endif

# ---- host-only helpers -------------------------------------------------------------
hooks:
	git config core.hooksPath .githooks
	@echo "git hooks installed (.githooks)"

lock:
	harness/lock.sh gen

help:
	@sed -n '2,11p' Makefile

# ---- the unikernel (M1, #15): host-side, outside the devcontainer --------------------------
m1-build:
	unikernel/build.sh product

m1-run:
	unikernel/run.sh

# The image (via m1-build), the test-only kernels, the source-list check, then every behaviour
# test booted through run.sh (the m1-run path), the run I/O tests, and the security tests.
m1-test: m1-build
	unikernel/build.sh tight wxprobe fuel flashprobe
	unikernel/gen-wamr-sources.sh --check
	unikernel/gen-wamr-sources.sh --check --aot
	unikernel/tests/run-tests.sh
	tests/security/wx/test_wx.sh
	PYTHONDONTWRITEBYTECODE=1 tests/security/runio/test_runio.py
	PYTHONDONTWRITEBYTECODE=1 tests/security/limits/test_cpu.py
	PYTHONDONTWRITEBYTECODE=1 tests/security/wasi/test_wasi.py
	PYTHONDONTWRITEBYTECODE=1 tests/security/wasi/test_grants.py
	PYTHONDONTWRITEBYTECODE=1 tests/security/wasi/test_state.py
	PYTHONDONTWRITEBYTECODE=1 tests/security/qemu/test_confine.py
