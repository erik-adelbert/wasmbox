#!/usr/bin/env bash
# The Stop hook (#8): silent when the only problem is a stale harness.lock, blocking (exit 2,
# message on stderr) on any other failure of the pre-push checks.
. "$(dirname "$0")/lib.sh"
hook_src="$REPO/.claude/hooks/stop-check.sh"

expect_ok   "hook runs check-prepush"   grep -q 'make --no-print-directory check-prepush' "$hook_src"
expect_fail "hook doesn't run check"    grep -qE 'make --no-print-directory check( |\)|$)' "$hook_src"

# Behaviour, in a scratch repo whose Makefile stands in for the real one. Inside the
# devcontainer (WASMBOX_DEVCONTAINER set), the hook runs make directly.
d="$(tmpdir)"; git init -q "$d"; git_id "$d"
mkdir -p "$d/.claude/hooks"
cp "$hook_src" "$d/.claude/hooks/"
echo x > "$d/dirty.txt"   # something to verify
run_hook() { # run_hook <stop_hook_active> ; prints "rc stderr"
  local err rc=0
  err="$(cd "$d" && printf '{"stop_hook_active":%s}' "$1" |
    WASMBOX_DEVCONTAINER=1 .claude/hooks/stop-check.sh 2>&1 >/dev/null)" || rc=$?
  printf '%s %s' "$rc" "$err"
}
mk() { printf 'check-prepush:\n\t@%s\ncheck:\n\t@exit 1\n' "$1" > "$d/Makefile"; }

# Stale lock only: check-prepush warns and passes (as the real one does), check would fail.
mk 'echo "== WARNING: harness.lock is stale." >&2'
r="$(run_hook false)"
expect_ok   "stale lock: exit 0"        test "${r%% *}" = 0
expect_ok   "stale lock: silent"        test "$r" = "0 "

# Any other failure blocks the stop, with the output.
mk 'echo "== shellcheck: SC2086 in x.sh" >&2; exit 1'
r="$(run_hook false)"
expect_ok   "failure: exit 2"           test "${r%% *}" = 2
expect_ok   "failure: names the check"  grep -q 'check-prepush fails' <<<"$r"
expect_ok   "failure: shows the output" grep -q 'SC2086' <<<"$r"

# Already blocked once in this stop sequence: let it stop (no loop).
r="$(run_hook true)"
expect_ok   "no loop"                   test "${r%% *}" = 0

# Clean tree, nothing unpushed: nothing to check.
rm "$d/dirty.txt" "$d/Makefile"; git -C "$d" add -A; git -C "$d" commit -qm init
rd="$(tmpdir)"; git init -q --bare "$rd"; git -C "$d" remote add up "$rd"
git -C "$d" push -q -u up HEAD:trunk 2>/dev/null
r="$(run_hook false)"
expect_ok   "clean tree: exit 0"        test "${r%% *}" = 0
done_tests
