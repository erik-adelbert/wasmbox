#!/usr/bin/env bash
# End-to-end: the PR gate with real SSH signatures.
. "$(dirname "$0")/lib.sh"
w="$(tmpdir)"
ssh-keygen -q -t ed25519 -N '' -C erika -f "$w/erika"
ssh-keygen -q -t ed25519 -N '' -C mallory -f "$w/mallory"

# base repo = a copy of the real harness + one trusted signer
b="$w/base"; git init -q -b main "$b"; git_id "$b"
mkdir -p "$b/harness" "$b/.github" "$b/src"
cp "$REPO"/harness/*.sh "$REPO/harness/protected.txt" "$b/harness/"
printf 't@example.invalid namespaces="git" %s\n' "$(cat "$w/erika.pub")" > "$b/.github/allowed_signers"
echo 'int main(void){return 0;}' > "$b/src/main.c"
WASMBOX_ROOT="$b" "$b/harness/lock.sh" gen >/dev/null
git -C "$b" add -A; git -C "$b" commit -qm "chore: init"
base_sha="$(git -C "$b" rev-parse HEAD)"

h="$w/head"; git clone -q "$b" "$h"; git_id "$h"
gate() { "$b/harness/gate.sh" "$b" "$h" "$base_sha" "$(git -C "$h" rev-parse HEAD)" "$@"; }
sign() { git -C "$h" -c gpg.format=ssh -c user.signingkey="$w/$1" commit -q -S --allow-empty -m "chore(harness): approve"; }
relock() { WASMBOX_ROOT="$h" "$h/harness/lock.sh" gen >/dev/null; }
# The lock as BASE's patterns make it (protected.txt's own hash current): wrong only in coverage.
relock_base() { WASMBOX_ROOT="$h" WASMBOX_PATTERNS="$b/harness/protected.txt" "$h/harness/lock.sh" gen >/dev/null; }

# 1. ordinary change: passes unsigned
echo '// x' >> "$h/src/main.c"; git -C "$h" commit -qam "feat: tweak main"
expect_ok   "unprotected unsigned"      gate "feat: tweak main"
expect_fail "bad PR title"              gate "tweak main"
# 2. bad commit subject inside the PR
git -C "$h" commit -q --allow-empty -m "wip"
expect_fail "bad commit in range"       gate "feat: tweak main"
git -C "$h" reset -q --hard HEAD~1
# 3. protected change, lock regenerated, unsigned: blocked
echo '# weakened' >> "$h/harness/commitlint.sh"; relock
git -C "$h" commit -qam "chore(harness): relax"
expect_fail "protected unsigned"        gate "chore(harness): relax"
# 4. signed by an untrusted key: blocked
sign mallory
expect_fail "protected wrong signer"    gate "chore(harness): relax"
# 5. signed by Erika: approved
sign erika
expect_ok   "protected erika-signed"    gate "chore(harness): relax"
# 6. agent pushes after approval: blocked again
echo '// later' >> "$h/src/main.c"; git -C "$h" commit -qam "fix: later change"
expect_fail "unsigned push after sign"  gate "chore(harness): relax"
# 7. PR adds its own signer: base's list still rules
git -C "$h" reset -q --hard "$base_sha"
printf 't@example.invalid namespaces="git" %s\n' "$(cat "$w/mallory.pub")" >> "$h/.github/allowed_signers"; relock
git -C "$h" add -A; git -C "$h" commit -qm "chore: add key"; sign mallory
expect_fail "self-added signer"         gate "chore: add key"
# 8. protected change without lock regen: blocked even if signed
git -C "$h" reset -q --hard "$base_sha"
echo '# x' >> "$h/harness/lib.sh"; git -C "$h" commit -qam "chore(harness): x"; sign erika
expect_fail "stale harness.lock"        gate "chore(harness): x"
# 9. deleting a protected file counts as touching it
git -C "$h" reset -q --hard "$base_sha"
git -C "$h" rm -q "$h/harness/gate.sh"; relock; git -C "$h" commit -qam "chore: cleanup"
expect_fail "protected deletion"        gate "chore: cleanup"
# 10. a PR protecting a new path, lock regenerated with it: passes signed, not unsigned
git -C "$h" reset -q --hard "$base_sha"
echo '{}' > "$h/src/list.json"; echo 'src/list.json' >> "$h/harness/protected.txt"; relock
git -C "$h" add -A; git -C "$h" commit -qm "build: protect the list"
expect_fail "new protected path unsigned" gate "build: protect the list"
sign erika
expect_ok   "new protected path signed"   gate "build: protect the list"
# 11. ... and its lock must cover the new path
git -C "$h" reset -q --hard "$base_sha"
echo '{}' > "$h/src/list.json"; git -C "$h" add -A; git -C "$h" commit -qm "build: the list"
echo 'src/list.json' >> "$h/harness/protected.txt"; relock_base
git -C "$h" commit -qam "build: protect it"; sign erika
expect_fail "new protected path, lock stale" gate "build: protect it"
# 12. a signed PR dropping a pattern: its lock must drop the file too
git -C "$h" reset -q --hard "$base_sha"
sed -i.bak '/^\.github\/\*$/d' "$h/harness/protected.txt"; rm -f "$h/harness/protected.txt.bak"
relock_base; git -C "$h" commit -qam "chore(harness): unprotect"; sign erika
expect_fail "dropped pattern, lock stale" gate "chore(harness): unprotect"
relock; git -C "$h" commit -qam "chore(harness): relock"; sign erika
expect_ok   "dropped pattern, relocked"   gate "chore(harness): unprotect"
# 13. a signed PR deleting protected.txt: refused (no patterns to verify the lock by)
git -C "$h" reset -q --hard "$base_sha"
git -C "$h" rm -q "$h/harness/protected.txt"; git -C "$h" commit -qm "chore(harness): drop the list"
sign erika
expect_fail "protected.txt deleted, signed" gate "chore(harness): drop the list"
done_tests
