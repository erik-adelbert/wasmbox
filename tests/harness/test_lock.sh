#!/usr/bin/env bash
. "$(dirname "$0")/lib.sh"
d="$(tmpdir)"; git init -q "$d"; git_id "$d"
mkdir -p "$d/harness" "$d/src"
printf 'harness/*\nMakefile\n' > "$d/harness/protected.txt"
echo a > "$d/Makefile"; echo b > "$d/src/x.c"; echo c > "$d/harness/tool.sh"
lock() { WASMBOX_ROOT="$d" WASMBOX_PATTERNS="$d/harness/protected.txt" "$REPO/harness/lock.sh" "$@"; }
expect_ok   "gen"                  lock gen
expect_ok   "lock lists protected" grep -q 'harness/tool.sh' "$d/harness.lock"
expect_fail "lock skips others"    grep -q 'src/x.c' "$d/harness.lock"
expect_ok   "verify clean"         lock verify
echo z > "$d/src/x.c"
expect_ok   "unprotected change"   lock verify
echo z > "$d/Makefile"
expect_fail "protected change"     lock verify
lock gen >/dev/null; echo new > "$d/harness/new.sh"
expect_fail "new protected file"   lock verify
rm "$d/harness/new.sh"; rm "$d/harness/tool.sh"
expect_fail "deleted protected"    lock verify
done_tests
