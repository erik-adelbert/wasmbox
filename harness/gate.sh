#!/usr/bin/env bash
# CI gate for pull requests. CI MUST run this script from a checkout of the BASE
# branch, so a PR can't weaken the gate that judges it.
#
#   gate.sh BASE_DIR HEAD_DIR BASE_SHA HEAD_SHA [PR_TITLE]
#
# Rules:
#   1. PR title (the squash commit subject) is a Conventional Commit.
#   2. Every commit in the PR is a Conventional Commit.
#   3. If the PR touches a protected path (per BASE's harness/protected.txt), the HEAD
#      commit must carry a valid SSH signature from a key in BASE's .github/allowed_signers.
#      A signature on the head commit covers the whole tree, so it approves the entire PR.
#      Any later unsigned push puts the gate back to red.
#   4. harness.lock in HEAD matches HEAD's protected files, by HEAD's patterns. They differ
#      from BASE's only if the PR changes harness/protected.txt, a protected path: rule 3
#      then requires the signature. (By BASE's patterns, a PR protecting a new path could
#      never pass: its lock covers the new path, which BASE's patterns don't.)
set -euo pipefail
[[ $# -ge 4 ]] || { echo "usage: gate.sh BASE_DIR HEAD_DIR BASE_SHA HEAD_SHA [PR_TITLE]" >&2; exit 2; }
base_dir="$(cd "$1" && pwd)"; head_dir="$(cd "$2" && pwd)"; base_sha="$3"; head_sha="$4"; title="${5:-}"
h="$base_dir/harness"
# shellcheck source=harness/lib.sh
. "$h/lib.sh"

summary() { if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then printf '%s\n' "$*" >> "$GITHUB_STEP_SUMMARY"; fi; printf '%s\n' "$*"; }
rc=0

# 1 + 2: commit hygiene
if [[ -n "$title" ]]; then "$h/commitlint.sh" --title "$title" || rc=1; fi
(cd "$head_dir" && "$h/commitlint.sh" --range "$base_sha..$head_sha") || rc=1

# 3: protected paths
protected=()
while IFS= read -r f; do
  if wb_is_protected "$f" "$h/protected.txt"; then protected+=("$f"); fi
done < <(git -C "$head_dir" diff --no-renames --name-only "$base_sha...$head_sha")

if [[ ${#protected[@]} -eq 0 ]]; then
  summary "gate: no protected paths touched"
else
  summary "gate: ${#protected[@]} protected path(s) touched:"
  for f in "${protected[@]}"; do summary "  - $f"; done
  signers="$base_dir/.github/allowed_signers"
  if [[ ! -s "$signers" ]]; then
    summary "gate: FAIL: base has no .github/allowed_signers, so nobody can approve protected changes"
    rc=1
  elif git -C "$head_dir" -c gpg.format=ssh -c gpg.ssh.allowedSignersFile="$signers" \
         verify-commit "$head_sha" >/dev/null 2>&1; then
    summary "gate: head commit ${head_sha:0:12} carries a trusted signature: approved"
  else
    summary "gate: FAIL: head commit ${head_sha:0:12} is not signed by a trusted key."
    summary "      Erika approves by pushing a signed commit on top of the PR:"
    summary "        git commit --allow-empty -S -m 'chore(harness): approve'"
    rc=1
  fi
fi

# 4: lock consistency (HEAD tree, HEAD patterns; the code is BASE's)
if [[ -f "$head_dir/harness/protected.txt" ]]; then
  WASMBOX_ROOT="$head_dir" WASMBOX_PATTERNS="$head_dir/harness/protected.txt" "$h/lock.sh" verify || rc=1
else
  summary "gate: FAIL: the PR removes harness/protected.txt"
  rc=1
fi

exit "$rc"
