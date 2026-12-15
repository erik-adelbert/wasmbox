#!/usr/bin/env bash
# harness.lock: sha256 of every protected file.
#   lock.sh gen      rewrite harness.lock from the working tree
#   lock.sh verify   fail if the working tree differs from harness.lock
# Regenerating the lock is easy on purpose: it is a tripwire that makes protected
# changes visible, not the gate. The gate is the signed head commit (harness/gate.sh).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=harness/lib.sh
. "$here/lib.sh"

root="$(wb_root)"
cd "$root"
patterns="${WASMBOX_PATTERNS:-$here/protected.txt}"

compute() {
  local f
  git ls-files -co --exclude-standard | LC_ALL=C sort | while IFS= read -r f; do
    [[ "$f" == harness.lock ]] && continue
    [[ -f "$f" ]] || continue
    if wb_is_protected "$f" "$patterns"; then wb_sha256 "$f"; fi
  done
}

case "${1:-verify}" in
  gen)
    compute > harness.lock
    echo "harness.lock: $(wc -l < harness.lock | tr -d ' ') protected files hashed"
    ;;
  verify)
    [[ -f harness.lock ]] || wb_die "harness.lock missing (run: make lock)"
    if ! diff -u harness.lock <(compute) > /tmp/wasmbox-lock.diff 2>&1; then
      echo "harness.lock mismatch: protected files changed:" >&2
      grep -E '^[-+][0-9a-f]' /tmp/wasmbox-lock.diff | sed 's/^/  /' >&2
      echo "These changes need Erika's signed approval (see CLAUDE.md, 'Protected paths')." >&2
      exit 1
    fi
    echo "harness.lock: ok"
    ;;
  *) wb_die "usage: lock.sh gen|verify" ;;
esac
