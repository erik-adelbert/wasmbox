#!/usr/bin/env bash
# Minimal test helpers for harness self-tests.
set -uo pipefail
export REPO
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
_fail=0; _n=0
_name="$(basename "$0" .sh)"
ok()   { _n=$((_n+1)); }
bad()  { _n=$((_n+1)); _fail=$((_fail+1)); printf '  FAIL %s: %s\n' "$_name" "$*" >&2; }
expect_ok()   { local _desc="$1"; shift; if "$@" >/dev/null 2>&1; then ok; else bad "$_desc (expected success)"; fi; }
expect_fail() { local _desc="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$_desc (expected failure)"; else ok; fi; }
done_tests()  { printf '  %-18s %d/%d\n' "$_name" $((_n-_fail)) "$_n"; [[ $_fail -eq 0 ]]; }
tmpdir()      { mktemp -d "${TMPDIR:-/tmp}/wbtest.XXXXXX"; }
git_id()      { git -C "$1" config user.name t; git -C "$1" config user.email t@example.invalid; git -C "$1" config commit.gpgsign false; }
