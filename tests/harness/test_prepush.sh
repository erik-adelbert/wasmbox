#!/usr/bin/env bash
# The pre-push check must run everything `make check` runs, except that lock-verify only
# warns (issue #2). Guards against a check added to `check` but forgotten in the hook.
. "$(dirname "$0")/lib.sh"

# Prerequisites of a Makefile rule, one per line, read from the rule line itself.
prereqs() { sed -n "s/^$1:[[:space:]]*//p" "$REPO/Makefile" | head -n1 | tr ' ' '\n' | sed '/^$/d' | sort; }

check="$(prereqs check)"
prepush="$(prereqs check-prepush)"
missing="$(comm -23 <(grep -vx lock-verify <<<"$check") <(printf '%s\n' "$prepush"))"

expect_ok   "check has prerequisites"          test -n "$check"
expect_ok   "check-prepush has prerequisites"  test -n "$prepush"
expect_ok   "check-prepush covers check"       test -z "$missing"
expect_fail "lock-verify isn't a hard prereq"  grep -qx lock-verify <<<"$prepush"
expect_ok   "lock is still verified (warning)" grep -q 'harness/lock.sh verify ||' <(sed -n '/^check-prepush:/,/^$/p' "$REPO/Makefile")
expect_ok   "hook runs check-prepush"          grep -qx 'exec make --no-print-directory check-prepush' "$REPO/.githooks/pre-push"
expect_ok   "pre-commit still checks secrets"  grep -q 'gitleaks git --staged' "$REPO/.githooks/pre-commit"
# shellcheck disable=SC2016 # a literal line of the hook, not an expansion
expect_ok   "pre-commit verifies the lock"     grep -qxF '"$root/harness/lock.sh" verify ||' "$REPO/.githooks/pre-commit"
expect_ok   "CI runs the full check"           grep -qE 'make( --no-print-directory)? check$' "$REPO/.github/workflows/ci.yml"
[[ -n "$missing" ]] && echo "  missing from check-prepush: $missing" >&2

# Behaviour of the real pre-commit hook in a scratch repo: a stale lock passes with a
# warning, a staged secret still blocks.
if command -v gitleaks >/dev/null 2>&1; then
  d="$(tmpdir)"; git init -q "$d"; git_id "$d"
  mkdir -p "$d/harness" "$d/.githooks"
  cp "$REPO/harness/lock.sh" "$REPO/harness/lib.sh" "$d/harness/"
  cp "$REPO/.githooks/pre-commit" "$d/.githooks/"
  printf 'harness/*\n' > "$d/harness/protected.txt"
  hook() { (cd "$d" && .githooks/pre-commit); }
  (cd "$d" && harness/lock.sh gen >/dev/null)
  echo ok > "$d/notes.txt"; git -C "$d" add notes.txt
  expect_ok   "pre-commit: clean"               hook
  echo "# changed" >> "$d/harness/lib.sh"
  expect_ok   "pre-commit: stale lock warns"    hook
  expect_ok   "pre-commit: warning is printed"  bash -c "cd '$d' && .githooks/pre-commit 2>&1 | grep -q 'WARNING: harness.lock is stale'"
  # A GitHub-token-shaped string, assembled here so this file holds no secret pattern.
  printf 'token = "%s%s"\n' "gh""p_" "x7Kq9Lm2Pz4Rt8Vw1Yb3Nc6Hd0Fj5Gs2Ae9U" > "$d/leak.env"
  git -C "$d" add leak.env
  expect_fail "pre-commit: staged secret blocks" hook
else
  echo "  (gitleaks not installed: pre-commit behaviour not tested here; it is in make check)" >&2
fi
done_tests
