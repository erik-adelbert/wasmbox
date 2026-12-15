#!/usr/bin/env bash
# PostToolUse(Edit|Write): immediate lint feedback on the file just written.
# Uses local tools when present; the full gate is `make check` (Stop hook + pre-push).
set -uo pipefail
path="$(jq -r '.tool_input.file_path // empty')"
[[ -f "$path" ]] || exit 0
out=""; rc=0
case "$path" in
  *.sh|*/.githooks/*) command -v shellcheck   >/dev/null && { out="$(shellcheck -x "$path" 2>&1)"; rc=$?; } ;;
  *.yml|*.yaml)       command -v yamllint     >/dev/null && { out="$(yamllint -s "$path" 2>&1)"; rc=$?; } ;;
  *.c|*.h)            command -v clang-format >/dev/null && { out="$(clang-format --dry-run --Werror "$path" 2>&1)"; rc=$?; } ;;
  *.tf)               command -v terraform    >/dev/null && { out="$(terraform fmt -check -diff "$path" 2>&1)"; rc=$?; } ;;
esac
if [[ $rc -ne 0 ]]; then
  printf 'lint feedback for %s:\n%s\n' "$path" "$out" >&2
  exit 2
fi
exit 0
