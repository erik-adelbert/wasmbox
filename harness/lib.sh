#!/usr/bin/env bash
# Shared helpers. Portable to macOS bash 3.2: no associative arrays, no mapfile.

# Repo root of the tree the *caller* is operating on (override with WASMBOX_ROOT).
wb_root() { printf '%s\n' "${WASMBOX_ROOT:-$(git rev-parse --show-toplevel)}"; }

# Print protected glob patterns from a protected.txt file (default: this harness's copy).
wb_patterns() {
  local file="${1:-$(dirname "${BASH_SOURCE[0]}")/protected.txt}"
  sed -e 's/#.*$//' -e 's/[[:space:]]*$//' "$file" | grep -v '^$' || true
}

# wb_is_protected PATH [PATTERNS_FILE] -> exit 0 if PATH matches a protected glob.
wb_is_protected() {
  local path="${1#./}" pat
  while IFS= read -r pat; do
    # shellcheck disable=SC2053  # glob match is intended
    [[ "$path" == $pat ]] && return 0
  done < <(wb_patterns "${2:-}")
  return 1
}

wb_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

wb_die() { printf 'harness: %s\n' "$*" >&2; exit 1; }
